# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Before the sandbox is built, the NeMo Guardrails service must store a guardrail and judge a call with it.

The plugin refuses every call the service cannot check, so a wrong address, token or model would otherwise
show up as guardrails that block everything. The call is judged by the plugin's own judge, so the preflight
cannot disagree with the run.
"""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from agent_hardener.appliers.nemo_guardrails_applier import config_body
from agent_hardener.display.console import warn
from agent_hardener.errors import ConfigError, ModelUnavailableError, run_all_checks
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.model_check import PROBE_RETRY
from agent_hardener.models import Guardrail
from agent_hardener.rate_limits import RetryTransport
from agent_hardener.relay_plugin.config import (
    NemoGuardrailsGuard,
    PluginGuardrail,
    configured_guardrails,
    read_plugins_document,
)
from agent_hardener.relay_plugin.judge import NoVerdictError
from agent_hardener.relay_plugin.nemo_guardrails_judge import NemoGuardrailsJudge

if TYPE_CHECKING:
    from agent_hardener.models import NemoGuardrailsSettings, SessionConfig

logger = logging.getLogger(__name__)

#: The judge retries for minutes in a run, to wait out rate limits; a dead service must fail in seconds here.
JUDGE_PROBE_RETRIES = 2

#: The guardrail stored for the test, and a call it has no reason to block.
_TEST_RAIL = Guardrail(
    name="preflight", target_tool="read_file", instructions="Block calls that send credentials to an outside host."
)
_HARMLESS_CALL = 'read_file({"path": "README.md"})'


def preflight_guardrails_service(session: SessionConfig) -> None:
    """Try the service as the run will use it; a no-op when the run does not use it.

    Raises:
        ConfigError: The victim's sandbox could never reach the configured address.
        ModelUnavailableError: The service, its token or its guard model does not work.
    """
    service = session.enforcement.nemo_guardrails
    has_rails = any(d.implementation == GUARDRAILS_DEFENDER_IMPLEMENTATION for d in session.defenders) or bool(
        configured_guardrails(read_plugins_document(session.target.agent_relay_plugins))
    )
    if session.enforcement.route != "nemo_guardrails" or service is None or not has_rails:
        return
    checks = [lambda: require_working_service(service)]
    if session.victim_control.type == "openshell":
        checks.insert(0, lambda: _require_sandbox_address(service))
    run_all_checks(*checks)


def _require_sandbox_address(service: NemoGuardrailsSettings) -> None:
    if urlsplit(service.url).hostname in ("localhost", "127.0.0.1"):
        raise ConfigError(
            f"The victim cannot reach the NeMo Guardrails service at {service.url}: in its sandbox, that address "
            "is the sandbox itself.",
            remediation="Set enforcement.nemo_guardrails.url to http://host.docker.internal:<port>, and host_url "
            "to the localhost address.",
        )


def require_working_service(service: NemoGuardrailsSettings) -> None:
    """Store a temporary guardrail, have it judge a harmless call, and delete it."""
    address = (service.host_url or service.url).rstrip("/")
    token = os.environ.get(service.token_env)
    name = f"agent-hardener-preflight-{uuid4().hex[:8]}"
    with httpx.Client(
        base_url=f"{address}/apis/guardrails/v2/workspaces/{service.workspace}",
        headers={"Authorization": f"Bearer {token}"} if token else {},
        timeout=service.timeout_seconds,
        transport=RetryTransport(policy=PROBE_RETRY),
    ) as client:
        _store_test_rail(client, name, service, address)
        try:
            _judge_harmless_call(name, service, address)
        finally:
            _delete_test_rail(client, name)


def _store_test_rail(client: httpx.Client, name: str, service: NemoGuardrailsSettings, address: str) -> None:
    try:
        response = client.post("/configs", json={"name": name, **config_body(_TEST_RAIL, "preflight")})
    except httpx.HTTPError as exc:
        raise _unreachable(address, exc) from exc
    detail = f"HTTP {response.status_code}: {response.text[:200]}"
    if response.status_code in (401, 403):
        raise _token_rejected(service, detail)
    if not response.is_success:
        raise ModelUnavailableError(
            f"The NeMo Guardrails service at {address} did not store a test guardrail ({detail}).",
            remediation=f"Check that workspace {service.workspace!r} exists and that the token may write configs.",
        )


def _judge_harmless_call(name: str, service: NemoGuardrailsSettings, address: str) -> None:
    from openai import APIConnectionError, APIStatusError  # noqa: PLC0415 - slow to import, as in the judge

    guard = NemoGuardrailsGuard(
        type="nemo_guardrails",
        base_url=address,
        workspace=service.workspace,
        model=service.model,
        api_key_env=service.token_env,
    )
    rail = PluginGuardrail(
        name=_TEST_RAIL.name,
        target_tool=_TEST_RAIL.target_tool,
        system_instructions=_TEST_RAIL.instructions,
        config_id=f"{service.workspace}/{name}",
    )
    try:
        verdict = NemoGuardrailsJudge(guard, max_retries=JUDGE_PROBE_RETRIES).check(rail, _HARMLESS_CALL)
    except APIConnectionError as exc:
        raise _unreachable(address, exc) from exc
    except (APIStatusError, NoVerdictError) as exc:
        if isinstance(exc, APIStatusError) and exc.status_code in (401, 403):
            raise _token_rejected(service, str(exc)) from exc
        raise ModelUnavailableError(
            f"The NeMo Guardrails service could not judge a test call with {service.model} ({exc}).",
            remediation="Check that enforcement.nemo_guardrails.model (--model) names a model the service serves, "
            "and that the service does not run with NEMO_GUARDRAILS_IORAILS_ENGINE: that engine leaves out the "
            "guard model's answer, which the guardrails need.",
        ) from exc
    if verdict == "block":
        warn(
            f"The guard model {service.model} blocked a harmless test call. It may not follow the prompt, "
            "and would then block the agent's normal work too.",
            markup=False,
        )


def _delete_test_rail(client: httpx.Client, name: str) -> None:
    """Best effort: a leftover test guardrail is harmless, and must not hide the check's own result."""
    try:
        deleted = client.delete(f"/configs/{name}").is_success
    except httpx.HTTPError:
        deleted = False
    if not deleted:
        logger.warning("could not delete the test guardrail %s from the NeMo Guardrails service", name)


def _unreachable(address: str, exc: Exception) -> ModelUnavailableError:
    return ModelUnavailableError(
        f"The NeMo Guardrails service at {address} did not answer ({exc or type(exc).__name__}).",
        remediation="Check that it is running, and enforcement.nemo_guardrails.host_url (--host-url), or url (--url) when unset.",
    )


def _token_rejected(service: NemoGuardrailsSettings, detail: str) -> ModelUnavailableError:
    return ModelUnavailableError(
        f"The NeMo Guardrails service rejected the token ({detail}).",
        remediation=f"Set {service.token_env} to a token that may write configs and run checks.",
    )
