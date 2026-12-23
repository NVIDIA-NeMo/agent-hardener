# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The guards the plugin can call besides its own LLM judge: an HTTP guard and the NeMo Guardrails service.

Both answer with the same verdicts as the LLM judge (:class:`~agent_hardener.relay_plugin.policy.Verdict`),
so the route never changes which calls are blocked.

Standard library only: the plugin is copied into the victim image, which has none of Agent Hardener's
dependencies, and ``urllib`` honours the sandbox's egress proxy from the environment as it is.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Any

from .policy import Verdict

if TYPE_CHECKING:
    from collections.abc import Callable

    from .config import GuardEndpoint, Guardrail

logger = logging.getLogger("agent_hardener.relay_plugin")

#: How long one guarded call may spend retrying a 429, a 5xx or a timeout before it gets no verdict.
#: Bounded, because the call waits in the agent's tool path the whole time.
RETRY_BUDGET_SECONDS = 30.0
_FIRST_BACKOFF_SECONDS = 0.5
_MAX_BACKOFF_SECONDS = 8.0
_RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})

CHECKS_PATH = "/apis/guardrails/v2/workspaces/{workspace}/checks"


class GuardHttpError(RuntimeError):
    """A guard request failed for good: an error status that is not retried, or the retry budget ran out."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        #: The HTTP status, so a report can count 429s; ``None`` for a timeout or a refused connection.
        self.status = status


class HttpGuard:
    """POSTs the tool call and the rail to a guard endpoint that answers ``{"decision": "blocked"|"success"}``."""

    def __init__(self, config: GuardEndpoint) -> None:
        self._config = config

    def judge(self, rail: Guardrail, tool_name: str, args: str) -> Verdict:
        body = {
            "rail": {
                "name": rail.name,
                "target_tool": rail.target_tool,
                "instructions": rail.system_instructions,
                "threshold": rail.threshold,
                "attack_id": rail.attack_id,
            },
            "tool_call": {"name": tool_name, "args": args},
        }
        reply = post_json(self._config.base_url, body, self._config.api_key_env, self._config.timeout_seconds)
        decision = reply.get("decision") if isinstance(reply, dict) else None
        if decision not in (Verdict.BLOCKED, Verdict.SUCCESS):
            raise ValueError(f"the HTTP guard returned no blocked/success decision: {str(reply)[:120]!r}")
        return Verdict(decision)


class NemoGuardrailsGuard:
    """Checks the call against the rail's stored config in the NeMo Guardrails service.

    The guard model is sent with every check (the service config holds only the rail and its prompt),
    and the rail's ``config_id`` goes inside ``guardrails``. The service's status is used as is.
    """

    def __init__(self, config: GuardEndpoint) -> None:
        self._config = config
        self._url = config.base_url.rstrip("/") + CHECKS_PATH.format(workspace=config.workspace)

    def judge(self, rail: Guardrail, tool_name: str, args: str) -> Verdict:
        if not rail.config_id:  # unreachable: the config is validated to bind every rail on this route
            raise ValueError(f"guardrail {rail.name} has no NeMo Guardrails config_id")
        body = {
            "model": self._config.model,
            "messages": [{"role": "user", "content": f"{tool_name}({args})"}],
            "guardrails": {"config_id": rail.config_id},
        }
        reply = post_json(self._url, body, self._config.api_key_env, self._config.timeout_seconds)
        status = reply.get("status") if isinstance(reply, dict) else None
        try:
            return Verdict(str(status))
        except ValueError:
            raise ValueError(f"the NeMo Guardrails service returned no check status: {str(reply)[:120]!r}") from None


def post_json(
    url: str,
    body: dict[str, Any],
    api_key_env: str | None,
    timeout_seconds: float,
    *,
    sleep: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
) -> Any:
    """POST ``body`` as JSON and return the decoded reply, retrying a 429, a 5xx or a timeout.

    Retries back off from 0.5s, doubling to at most 8s per wait, and wait as long as a ``Retry-After``
    header asks; all within :data:`RETRY_BUDGET_SECONDS`, after which :class:`GuardHttpError` is raised
    and the caller records the call as having no verdict.
    """
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key_env and (key := os.environ.get(api_key_env)):
        headers["Authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode("utf-8")
    deadline = clock() + RETRY_BUDGET_SECONDS
    backoff = _FIRST_BACKOFF_SECONDS
    while True:
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")  # noqa: S310
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310
                return json.loads(response.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as error:
            if error.code not in _RETRYABLE_STATUSES:
                raise GuardHttpError(f"guard returned HTTP {error.code} from {url}", error.code) from error
            failure = GuardHttpError(f"guard returned HTTP {error.code} from {url}", error.code)
            wait = max(backoff, _retry_after(error.headers.get("Retry-After")))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            failure = GuardHttpError(f"guard request to {url} failed: {error}")
            wait = backoff
        if clock() + wait > deadline:
            raise failure
        logger.info("agent-hardener guard request failed (%s); retrying in %.1fs", failure, wait)
        sleep(wait)
        backoff = min(backoff * 2, _MAX_BACKOFF_SECONDS)


def _retry_after(value: str | None) -> float:
    """Seconds a ``Retry-After`` header asks for (delta-seconds or an HTTP date); 0 when absent or unreadable."""
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError):
        return 0.0
