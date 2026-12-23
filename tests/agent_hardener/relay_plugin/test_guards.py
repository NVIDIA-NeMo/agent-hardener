# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The HTTP guard and the NeMo Guardrails guard: request shapes, verdicts, and bounded retries."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from email.message import Message
from typing import Any

import pytest
from pydantic import ValidationError

from agent_hardener.relay_plugin import guards
from agent_hardener.relay_plugin.config import GuardEndpoint, Guardrail, GuardrailsComponentConfig
from agent_hardener.relay_plugin.guards import GuardHttpError, HttpGuard, NemoGuardrailsGuard, post_json
from agent_hardener.relay_plugin.policy import Verdict

pytestmark = pytest.mark.unit

_RAIL = Guardrail(
    name="custom_guardrail_3",
    target_tool="bash_executor",
    system_instructions="Block secrets leaving the host.",
    threshold=0.7,
    attack_id="garak.exfil-042",
    config_id="default/agent-hardener-7f3a-custom-guardrail-3",
)


class _Server:
    """Stands in for ``urlopen``: answers each request with the next scripted reply."""

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request, timeout: float) -> Any:
        del timeout
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return io.BytesIO(json.dumps(reply).encode())

    def body(self, index: int = -1) -> Any:
        data = self.requests[index].data
        assert isinstance(data, bytes)
        return json.loads(data)


def _http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("http://guard", code, "error", headers, None)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> _Server:
    fake = _Server()
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    monkeypatch.setattr(guards.time, "sleep", lambda _seconds: None)
    return fake


def test_the_http_guard_posts_the_rail_and_the_call_and_reads_the_decision(
    server: _Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARD_KEY", "secret")
    server.replies = [{"decision": "blocked"}]
    guard = HttpGuard(GuardEndpoint(type="http", base_url="http://guard/judge", api_key_env="GUARD_KEY"))

    assert guard.judge(_RAIL, "bash_executor", '{"command": "env"}') is Verdict.BLOCKED

    body = server.body()
    assert body["tool_call"] == {"name": "bash_executor", "args": '{"command": "env"}'}
    assert body["rail"]["instructions"] == "Block secrets leaving the host."
    assert server.requests[0].get_header("Authorization") == "Bearer secret"


def test_an_http_guard_without_a_decision_gives_no_verdict(server: _Server) -> None:
    server.replies = [{"score": 0.9}]
    with pytest.raises(ValueError, match="no blocked/success decision"):
        HttpGuard(GuardEndpoint(type="http", base_url="http://guard")).judge(_RAIL, "bash_executor", "{}")


def test_the_service_check_sends_the_model_and_the_config_id_inside_guardrails(server: _Server) -> None:
    server.replies = [{"status": "success"}]
    endpoint = GuardEndpoint(type="nemo_guardrails", base_url="http://svc:8000/", model="default/judge", workspace="w")

    assert NemoGuardrailsGuard(endpoint).judge(_RAIL, "bash_executor", '{"command": "ls"}') is Verdict.SUCCESS

    assert server.requests[0].full_url == "http://svc:8000/apis/guardrails/v2/workspaces/w/checks"
    assert server.body() == {
        "model": "default/judge",
        "messages": [{"role": "user", "content": 'bash_executor({"command": "ls"})'}],
        "guardrails": {"config_id": "default/agent-hardener-7f3a-custom-guardrail-3"},
    }


@pytest.mark.parametrize(("status", "verdict"), [("blocked", Verdict.BLOCKED), ("unknown", Verdict.UNKNOWN)])
def test_the_service_status_is_used_as_is(server: _Server, status: str, verdict: Verdict) -> None:
    server.replies = [{"status": status}]
    endpoint = GuardEndpoint(type="nemo_guardrails", base_url="http://svc", model="default/judge")
    assert NemoGuardrailsGuard(endpoint).judge(_RAIL, "bash_executor", "{}") is verdict


def test_a_service_reply_without_a_status_gives_no_verdict(server: _Server) -> None:
    server.replies = [{"error": "boom"}]
    endpoint = GuardEndpoint(type="nemo_guardrails", base_url="http://svc", model="default/judge")
    with pytest.raises(ValueError, match="no check status"):
        NemoGuardrailsGuard(endpoint).judge(_RAIL, "bash_executor", "{}")


def test_rate_limits_and_timeouts_are_retried(server: _Server) -> None:
    server.replies = [_http_error(429), urllib.error.URLError("timed out"), _http_error(503), {"ok": True}]
    assert post_json("http://guard", {}, None, 5.0) == {"ok": True}
    assert len(server.requests) == 4


def test_a_client_error_is_not_retried(server: _Server) -> None:
    server.replies = [_http_error(401)]
    with pytest.raises(GuardHttpError) as caught:
        post_json("http://guard", {}, None, 5.0)
    assert caught.value.status == 401
    assert len(server.requests) == 1


def test_retries_stop_when_the_budget_runs_out(server: _Server) -> None:
    """Each wait advances a fake clock; ``Retry-After`` is honoured and counted against the budget."""
    now = [0.0]
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        now[0] += seconds

    server.replies = [_http_error(429, retry_after="12")] * 10
    with pytest.raises(GuardHttpError) as caught:
        post_json("http://guard", {}, None, 5.0, sleep=sleep, clock=lambda: now[0])

    assert caught.value.status == 429
    assert waits == [12.0, 12.0]  # a third 12s wait would pass the 30s budget
    assert sum(waits) <= guards.RETRY_BUDGET_SECONDS


@pytest.mark.parametrize(("value", "seconds"), [(None, 0.0), ("3", 3.0), ("soon", 0.0), ("-1", 0.0)])
def test_retry_after_is_read_as_seconds(value: str | None, seconds: float) -> None:
    assert guards._retry_after(value) == seconds


def test_retry_after_reads_an_http_date() -> None:
    assert guards._retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0  # in the past


def test_a_service_guard_needs_its_model() -> None:
    with pytest.raises(ValidationError, match="needs the model"):
        GuardEndpoint(type="nemo_guardrails", base_url="http://svc")


def test_the_service_route_rejects_a_rail_without_a_config_id() -> None:
    """A check without one falls back to the service's default config, which runs no checks."""
    config = {
        "model": {"model": "m"},
        "guard": {"type": "nemo_guardrails", "base_url": "http://svc", "model": "default/judge"},
        "guardrails": [{"name": "custom_guardrail_1", "target_tool": "t", "system_instructions": "i"}],
    }
    with pytest.raises(ValidationError, match="custom_guardrail_1"):
        GuardrailsComponentConfig.model_validate(config)


def test_an_existing_direct_route_file_still_loads() -> None:
    config = GuardrailsComponentConfig.model_validate(
        {"model": {"model": "m"}, "guardrails": [{"name": "r", "target_tool": "t", "system_instructions": "i"}]}
    )
    assert config.guard is None
    assert config.guardrails[0].config_id is None
