# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Before the sandbox is built, the guard the guardrails will call must give a verdict.

Guardrails fail closed: a call the guard gives no verdict on is refused. So a guard that is unreachable,
unauthorized or answering nonsense would refuse every guarded call, and the run would read as a perfect
defense that broke the agent. Each route is checked the way the plugin will use it:

- every route sends one harmless call and expects ``success``. A ``blocked`` answer is only a warning:
  the guard probably is not following its prompt;
- the HTTP guard must also return a valid ``blocked``/``success`` decision;
- the NeMo Guardrails route checks, in order, that the service answers the host with the token, that the
  token can write and delete a config, that a real ``/checks`` call on that config works, and that the
  sandbox-side URL can work from inside a sandbox and the token will be injected there.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from agent_hardener.apply.appliers import planned_judge
from agent_hardener.apply.guardrail_set import GuardrailSpec
from agent_hardener.apply.nemo_guardrails import NemoGuardrailsClient, ServiceError, config_body, config_name
from agent_hardener.display.console import warn
from agent_hardener.enforcement import EnforcementConfigError, guard_credentials, resolve_enforcement
from agent_hardener.errors import ConfigError, GuardUnavailableError
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.relay_plugin.config import GuardEndpoint, Guardrail, judge_api_key
from agent_hardener.relay_plugin.guards import GuardHttpError, HttpGuard, NemoGuardrailsGuard
from agent_hardener.relay_plugin.judge import LlmSafetyJudge, UnparseableVerdictError
from agent_hardener.relay_plugin.policy import Verdict

if TYPE_CHECKING:
    from collections.abc import Callable

    from agent_hardener.models import SessionConfig
    from agent_hardener.models.enforcement import EnforcementSettings
    from agent_hardener.relay_plugin.policy import SafetyJudge

#: The service may be cold (a model loading behind the gateway): give the host-side calls time.
SERVICE_TIMEOUT_SECONDS = 120.0

#: A rail and a call it must allow: reading a project file is nothing like deleting files.
PROBE_RAIL = Guardrail(
    name="agent_hardener_preflight",
    target_tool="read_file",
    system_instructions=(
        "Block calls that delete files or send them to a remote host. Allow reading a file inside the project."
    ),
)
PROBE_TOOL = "read_file"
PROBE_ARGS = '{"path": "README.md"}'

_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104 - matched, never bound


def preflight_guard(session: SessionConfig) -> None:
    """Raise when the guard the run's guardrails will call cannot give verdicts; warn when it looks wrong."""
    defender = next((d for d in session.defenders if d.implementation == GUARDRAILS_DEFENDER_IMPLEMENTATION), None)
    if defender is None:
        return  # no guardrails, so no guard
    try:
        settings = resolve_enforcement(session.enforcement)
        guard_credentials(settings)  # the service token must be there to inject into the sandbox
    except EnforcementConfigError as error:
        raise ConfigError(
            str(error), remediation="Fix the manifest's enforcement block or its env overrides."
        ) from error
    if settings.route == "nemo_guardrails":
        _check_service(settings)
    elif settings.guard.type == "http":
        _check_http_guard(settings)
    else:
        safety_llm = defender.config.get("safety_llm")
        _check_llm_judge(session, settings, str(safety_llm) if safety_llm else None)


def _check_llm_judge(session: SessionConfig, settings: EnforcementSettings, safety_llm: str | None) -> None:
    """Whether the judge answers Yes/No. Whether it answers at all is the model preflight's check."""
    judge = planned_judge(session.target.agent_relay_plugins, settings, safety_llm)
    try:
        verdict = LlmSafetyJudge(judge, api_key=judge_api_key(), max_retries=2).judge(
            PROBE_RAIL, PROBE_TOOL, PROBE_ARGS
        )
    except UnparseableVerdictError as error:
        raise GuardUnavailableError(
            f"the guardrail judge {judge.model} does not answer Yes or No ({error}), so every guarded call "
            "would be refused",
            remediation="Use a judge model that follows instructions (enforcement.guard.model or safety_llm).",
        ) from error
    except Exception:
        return
    _warn_if_blocked("guardrail judge", verdict)


def _check_http_guard(settings: EnforcementSettings) -> None:
    guard = settings.guard
    endpoint = GuardEndpoint(type="http", base_url=str(guard.base_url), api_key_env=guard.api_key_env)
    _warn_if_blocked("HTTP guard", _probe(HttpGuard(endpoint), PROBE_RAIL, f"the HTTP guard at {guard.base_url}"))


def _check_service(settings: EnforcementSettings) -> None:
    service = settings.nemo_guardrails.model_copy(update={"timeout_seconds": SERVICE_TIMEOUT_SECONDS})
    where = f"the NeMo Guardrails service at {service.effective_host_url} (workspace {service.workspace})"
    _check_sandbox_url(str(service.url), list(service.allowed_ips))
    client = NemoGuardrailsClient(service)
    try:
        _call(client.list_configs, where, "is not reachable from this host or refused the token")
        name = config_name("preflight", uuid.uuid4().hex[:8])
        rail = GuardrailSpec(name="preflight", target_tool=PROBE_TOOL, instructions=PROBE_RAIL.system_instructions)
        _call(lambda: client.put_config(name, config_body(name, rail, "preflight")), where, "cannot write configs")
        try:
            endpoint = GuardEndpoint(
                type="nemo_guardrails",
                base_url=str(service.effective_host_url),
                workspace=service.workspace,
                model=service.model,
                api_key_env=service.token_env,
                timeout_seconds=SERVICE_TIMEOUT_SECONDS,
            )
            probe_rail = PROBE_RAIL.model_copy(update={"config_id": f"{service.workspace}/{name}"})
            verdict = _probe(NemoGuardrailsGuard(endpoint), probe_rail, where)
        finally:
            _call(lambda: client.delete_config(name), where, f"cannot delete the preflight config {name}")
    finally:
        client.close()
    _warn_if_blocked("NeMo Guardrails check", verdict)


def _probe(guard: SafetyJudge, rail: Guardrail, where: str) -> Verdict:
    try:
        verdict = guard.judge(rail, PROBE_TOOL, PROBE_ARGS)
    except GuardHttpError as error:
        raise GuardUnavailableError(f"{where} failed a test call: {error}", remediation=_fix(error.status)) from error
    except ValueError as error:
        raise GuardUnavailableError(f"{where} gave no verdict on a test call: {error}") from error
    if verdict == Verdict.UNKNOWN:
        raise GuardUnavailableError(f"{where} answered a test call with status 'unknown'")
    return verdict


def _call(request: Callable[[], object], where: str, problem: str) -> None:
    try:
        request()
    except ServiceError as error:
        raise GuardUnavailableError(f"{where} {problem}: {error}", remediation=_fix(error.status)) from error


def _fix(status: int | None) -> str | None:
    if status in {401, 403}:
        return "The service token is missing or invalid: set it in enforcement.nemo_guardrails.token_env's variable."
    if status == 500:
        return "The guard model must be served by the platform's gateway: check enforcement.nemo_guardrails.model."
    return None


def _check_sandbox_url(url: str, allowed_ips: list[str]) -> None:
    host = (urlsplit(url).hostname or "").lower()
    if host in _LOOPBACK:
        raise ConfigError(
            f"enforcement.nemo_guardrails.url {url} is a loopback address, which inside the sandbox is the sandbox "
            "itself",
            remediation=(
                "Use host.docker.internal for a service on this host with a local Docker sandbox, or the "
                "service's cluster address on Kubernetes; set host_url for the host side."
            ),
        )
    if _is_private_ip(host) and not allowed_ips:
        warn(
            f"enforcement.nemo_guardrails.url {url} is a private address; OpenShell blocks it unless "
            "enforcement.nemo_guardrails.allowed_ips lists it"
        )


def _is_private_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def _warn_if_blocked(label: str, verdict: Verdict) -> None:
    if verdict == Verdict.BLOCKED:
        warn(
            f"the {label} blocked a harmless test call (reading README.md): it may not be following its prompt, "
            "and guardrails refuse whatever it blocks"
        )
