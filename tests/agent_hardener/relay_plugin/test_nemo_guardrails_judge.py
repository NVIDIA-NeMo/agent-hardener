# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Which judge a guardrail gets, and the request the NeMo Guardrails service receives for a tool call."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from pydantic import ValidationError

from agent_hardener.relay_plugin import plugin
from agent_hardener.relay_plugin.config import GuardrailsComponentConfig, NemoGuardrailsGuard, PluginGuardrail
from agent_hardener.relay_plugin.judge import LlmSafetyJudge, NoVerdictError
from agent_hardener.relay_plugin.nemo_guardrails_judge import NemoGuardrailsJudge

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.unit

TOKEN_ENV = "GUARDRAILS_TOKEN"
RAIL = PluginGuardrail(name="r", target_tool="bash", system_instructions="Block x.", config_id="default/rail-1")


def _reply(answer: str | None, status: str = "blocked") -> dict[str, Any]:
    """A reply of the service's check endpoint, with the fields its code fills in for a self-check."""
    call = {"task": "self_check_input", "prompt": "You are a security guardrail...", "completion": answer}
    log = {"activated_rails": [], "llm_calls": [{key: value for key, value in call.items() if value is not None}]}
    return {
        "status": status,
        "rails_status": {"self check input": {"status": status}},
        "guardrails_data": {"log": log},
    }


class _Service(HTTPServer):
    """Answers with ``replies`` in order, keeping every request."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.replies: list[tuple[int, Any]] = []
        self.requests: list[tuple[str, str | None, Any]] = []


class _Handler(BaseHTTPRequestHandler):
    server: _Service

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, self.headers.get("Authorization"), body))
        status, reply = self.server.replies.pop(0)
        payload = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("retry-after-ms", "1")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_: Any) -> None:
        """Keep the test output clean."""


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Service]:
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    server = _Service()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _guard(base_url: str = "http://service") -> dict[str, Any]:
    return {
        "type": "nemo_guardrails",
        "base_url": base_url,
        "workspace": "default",
        "model": "default/judge",
        "api_key_env": TOKEN_ENV,
    }


def _judge(service: _Service) -> NemoGuardrailsJudge:
    guard = NemoGuardrailsGuard(**_guard(f"http://127.0.0.1:{service.server_port}/"))
    return NemoGuardrailsJudge(guard)


def test_the_service_is_asked_about_the_call_with_the_stored_config(
    service: _Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TOKEN_ENV, "secret")
    service.replies = [(200, _reply("unsafe")), (200, _reply("safe", "success"))]
    judge = _judge(service)

    assert [judge.check(RAIL, 'bash({"command": "id"})') for _ in range(2)] == ["block", "allow"]
    assert service.requests[0] == (
        "/apis/guardrails/v2/workspaces/default/checks",
        "Bearer secret",
        {
            "model": "default/judge",
            "messages": [{"role": "user", "content": 'bash({"command": "id"})'}],
            "guardrails": {"config_id": "default/rail-1", "options": {"log": {"llm_calls": True}}},
        },
    )


def test_a_rate_limit_is_retried_and_no_token_sends_no_header(
    service: _Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "the-victims-own-key")
    service.replies = [(429, {}), (503, {}), (200, _reply("safe", "success"))]

    assert _judge(service).check(RAIL, "bash({})") == "allow"
    assert [authorization for _path, authorization, _body in service.requests] == [None, None, None]


@pytest.mark.parametrize(
    ("answer", "status"),
    # The status is what the service makes of each answer.
    [("", "blocked"), ("I can't tell.", "blocked"), ("not safe", "success"), ("safe or unsafe", "success")],
)
def test_an_unclear_answer_is_no_verdict_whatever_the_service_made_of_it(
    service: _Service, answer: str, status: str
) -> None:
    service.replies = [(200, _reply(answer, status))]
    with pytest.raises(NoVerdictError):
        _judge(service).check(RAIL, "bash({})")


@pytest.mark.parametrize(
    "reply",
    [
        {"status": "blocked"},
        {"status": "success", "guardrails_data": {"log": {"activated_rails": []}}},
        {"status": "blocked", "guardrails_data": {"log": {"llm_calls": []}}},
        _reply(None),
        {},
        ["blocked"],
    ],
)
def test_a_reply_without_the_guard_models_answer_raises(service: _Service, reply: Any) -> None:
    service.replies = [(200, reply)]
    with pytest.raises(NoVerdictError, match="did not include the guard model's answer"):
        _judge(service).check(RAIL, "bash({})")


@pytest.mark.parametrize("on_service", [True, False])
def test_the_guard_table_decides_which_judge_is_asked(
    monkeypatch: pytest.MonkeyPatch, plugin_config: Callable[..., dict[str, Any]], on_service: bool
) -> None:
    config = plugin_config(count=2)
    if on_service:
        config["guard"] = _guard()
        for rail in config["guardrails"]:
            rail["config_id"] = f"default/{rail['name']}"
    judges: list[Any] = []
    monkeypatch.setattr(plugin, "_intercept", lambda _rail, judge, _message: judges.append(judge))
    monkeypatch.setattr(plugin, "_LATCH_DISABLED", True)

    context: Any = SimpleNamespace(register_tool_execution_intercept=lambda *_: None)
    plugin.AgentHardenerGuardrailPlugin().register(config, context)

    assert [type(judge) for judge in judges] == [NemoGuardrailsJudge if on_service else LlmSafetyJudge] * 2


def test_a_guardrail_the_service_does_not_have_is_rejected(plugin_config: Callable[..., dict[str, Any]]) -> None:
    with pytest.raises(
        ValidationError, match="without a config_id for the NeMo Guardrails service: custom_guardrail_1"
    ):
        GuardrailsComponentConfig.model_validate({**plugin_config(), "guard": _guard()})
