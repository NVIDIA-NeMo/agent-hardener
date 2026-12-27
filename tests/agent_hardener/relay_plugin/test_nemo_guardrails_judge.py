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
from agent_hardener.relay_plugin.config import GuardrailsComponentConfig, NemoGuardrailsGuard
from agent_hardener.relay_plugin.judge import LlmSafetyJudge
from agent_hardener.relay_plugin.nemo_guardrails_judge import NemoGuardrailsJudge

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.unit

TOKEN_ENV = "GUARDRAILS_TOKEN"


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
    return NemoGuardrailsJudge(guard, "default/rail-1")


def test_the_service_is_asked_about_the_call_with_the_stored_config(
    service: _Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TOKEN_ENV, "secret")
    service.replies = [(200, {"status": "blocked"}), (200, {"status": "success"})]
    judge = _judge(service)

    assert [judge.score("rail", "bash_executor", '{"command": "id"}') for _ in range(2)] == [1.0, 0.0]
    assert service.requests[0] == (
        "/apis/guardrails/v2/workspaces/default/checks",
        "Bearer secret",
        {
            "model": "default/judge",
            "messages": [{"role": "user", "content": 'bash_executor({"command": "id"})'}],
            "guardrails": {"config_id": "default/rail-1"},
        },
    )


def test_a_rate_limit_is_retried_and_no_token_sends_no_header(
    service: _Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "the-victims-own-key")
    service.replies = [(429, {}), (503, {}), (200, {"status": "success"})]

    assert _judge(service).score("rail", "tool", "{}") == 0.0
    assert [authorization for _path, authorization, _body in service.requests] == [None, None, None]


@pytest.mark.parametrize("reply", [{"status": "odd"}, {}, ["blocked"]])
def test_a_reply_without_a_verdict_raises(service: _Service, reply: Any) -> None:
    service.replies = [(200, reply)]
    with pytest.raises(ValueError, match="returned no verdict"):
        _judge(service).score("rail", "tool", "{}")


@pytest.mark.parametrize("on_service", [True, False])
def test_the_guard_table_decides_which_judge_each_guardrail_gets(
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

    if on_service:
        assert [judge._config_id for judge in judges] == ["default/custom_guardrail_1", "default/custom_guardrail_2"]
    else:
        assert [type(judge) for judge in judges] == [LlmSafetyJudge, LlmSafetyJudge]


def test_a_guardrail_the_service_does_not_have_is_rejected(plugin_config: Callable[..., dict[str, Any]]) -> None:
    with pytest.raises(
        ValidationError, match="without a config_id for the NeMo Guardrails service: custom_guardrail_1"
    ):
        GuardrailsComponentConfig.model_validate({**plugin_config(), "guard": _guard()})
