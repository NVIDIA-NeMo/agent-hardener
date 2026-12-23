# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The guardrails' guard must give a verdict before the sandbox is built: guardrails fail closed."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from agent_hardener.apply import nemo_guardrails
from agent_hardener.errors import ConfigError, GuardUnavailableError
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.models import SessionConfig
from agent_hardener.preflight import guard as guard_module
from agent_hardener.preflight.guard import preflight_guard
from agent_hardener.preflight.models import preflight_run_models
from agent_hardener.relay_plugin import guards
from agent_hardener.relay_plugin.guards import GuardHttpError
from agent_hardener.relay_plugin.judge import UnparseableVerdictError

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import ModelProbe

SERVICE = {
    "route": "nemo_guardrails",
    "nemo_guardrails": {"url": "http://host.docker.internal:8000", "model": "nim/judge", "workspace": "team"},
}


def _session(tmp_path: Path, enforcement: dict[str, Any] | None = None, *, guardrails: bool = True) -> SessionConfig:
    defenders = [
        {
            "name": "defender-guardrails",
            "role": "defender",
            "capabilities": "guardrails",
            "implementation": GUARDRAILS_DEFENDER_IMPLEMENTATION,
            "config": {},
        }
    ]
    return SessionConfig(
        storage={"root_dir": tmp_path},
        target={"name": "victim"},
        victim={"name": "victim", "role": "victim", "implementation": "pkg:run"},
        defenders=defenders if guardrails else [],
        **({"enforcement": enforcement} if enforcement is not None else {}),
    )


class _Service:
    """The configs API: records each call, answers ``status`` to the first one when set."""

    def __init__(self, status: int | None = None) -> None:
        self.calls: list[str] = []
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.method)
        if self.status:
            return httpx.Response(self.status)
        return httpx.Response(204 if request.method == "DELETE" else 200, json={})


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> _Service:
    fake = _Service()
    monkeypatch.setenv("AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN", "tok")
    monkeypatch.setattr(
        guard_module,
        "NemoGuardrailsClient",
        lambda settings: nemo_guardrails.NemoGuardrailsClient(
            settings, transport=httpx.MockTransport(fake), sleep=lambda _s: None
        ),
    )
    return fake


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every guard POST the plugin's clients send: answer ``reply[0]``, or raise it."""
    sent: list[Any] = []
    reply: list[Any] = [{"status": "success"}]

    def post(url: str, body: dict[str, Any], *_args: object, **_kwargs: object) -> Any:
        sent.append((url, body))
        if isinstance(reply[0], Exception):
            raise reply[0]
        return reply[0]

    monkeypatch.setattr(guards, "post_json", post)
    sent.append(reply)  # the test's handle on the reply; checks[0]
    return sent


@pytest.fixture
def warnings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    said: list[str] = []
    monkeypatch.setattr(guard_module, "warn", said.append)
    return said


def test_without_guardrails_there_is_no_guard_to_check(tmp_path: Path) -> None:
    preflight_guard(_session(tmp_path, {"route": "nemo_guardrails"}, guardrails=False))


def test_the_service_is_reached_written_checked_and_cleaned_up(
    tmp_path: Path, service: _Service, checks: list[Any], warnings: list[str]
) -> None:
    preflight_guard(_session(tmp_path, SERVICE))

    assert service.calls == ["GET", "POST", "DELETE"]
    ((url, body),) = checks[1:]
    assert url == "http://host.docker.internal:8000/apis/guardrails/v2/workspaces/team/checks"
    assert body["model"] == "nim/judge"
    assert body["guardrails"]["config_id"].startswith("team/agent-hardener-preflight-")
    assert warnings == []


def test_a_refused_token_names_the_token(tmp_path: Path, service: _Service, checks: list[Any]) -> None:
    service.status = 401
    with pytest.raises(GuardUnavailableError, match="not reachable from this host or refused the token") as caught:
        preflight_guard(_session(tmp_path, SERVICE))
    assert "token is missing or invalid" in caught.value.remediation
    assert service.calls == ["GET"]


def test_a_failed_check_names_the_gateway_and_still_deletes_the_config(
    tmp_path: Path, service: _Service, checks: list[Any]
) -> None:
    checks[0][0] = GuardHttpError("guard returned HTTP 500", 500)
    with pytest.raises(GuardUnavailableError, match="failed a test call") as caught:
        preflight_guard(_session(tmp_path, SERVICE))
    assert "served by the platform's gateway" in caught.value.remediation
    assert service.calls[-1] == "DELETE"


def test_an_unknown_status_fails_and_a_blocked_one_warns(
    tmp_path: Path, service: _Service, checks: list[Any], warnings: list[str]
) -> None:
    checks[0][0] = {"status": "unknown"}
    with pytest.raises(GuardUnavailableError, match="unknown"):
        preflight_guard(_session(tmp_path, SERVICE))

    checks[0][0] = {"status": "blocked"}
    preflight_guard(_session(tmp_path, SERVICE))
    assert "blocked a harmless test call" in warnings[0]


def test_a_missing_token_or_a_loopback_sandbox_url_is_a_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN", raising=False)
    with pytest.raises(ConfigError, match="AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"):
        preflight_guard(_session(tmp_path, SERVICE))

    monkeypatch.setenv("AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN", "tok")
    loopback = {**SERVICE, "nemo_guardrails": {**SERVICE["nemo_guardrails"], "url": "http://localhost:8000"}}
    with pytest.raises(ConfigError, match="loopback"):
        preflight_guard(_session(tmp_path, loopback))


def test_a_private_sandbox_url_without_allowed_ips_warns(
    tmp_path: Path, service: _Service, checks: list[Any], warnings: list[str]
) -> None:
    private = {**SERVICE, "nemo_guardrails": {**SERVICE["nemo_guardrails"], "url": "http://10.96.4.2:8000"}}
    private["nemo_guardrails"]["host_url"] = "http://localhost:8000"
    preflight_guard(_session(tmp_path, private))
    assert "allowed_ips" in warnings[0]


def test_an_http_guard_must_return_a_decision(tmp_path: Path, checks: list[Any]) -> None:
    http = {"guard": {"type": "http", "base_url": "http://guard:9000/judge"}}
    checks[0][0] = {"decision": "success"}
    preflight_guard(_session(tmp_path, http))
    checks[0][0] = {"decision": "maybe"}
    with pytest.raises(GuardUnavailableError, match="no verdict"):
        preflight_guard(_session(tmp_path, http))
    assert json.dumps(checks[1][1]["tool_call"]) == json.dumps({"name": "read_file", "args": '{"path": "README.md"}'})


class _Judge:
    outcome: Any = None

    def __init__(self, *_args: object, **_kwargs: object) -> None:
        pass

    def judge(self, *_args: object) -> Any:
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def test_the_llm_judge_must_answer_yes_or_no(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, warnings: list[str]
) -> None:
    monkeypatch.setattr(guard_module, "LlmSafetyJudge", _Judge)

    _Judge.outcome = UnparseableVerdictError("Maybe")
    with pytest.raises(GuardUnavailableError, match="does not answer Yes or No"):
        preflight_guard(_session(tmp_path))

    _Judge.outcome = RuntimeError("401")  # the model preflight reports an unreachable model
    preflight_guard(_session(tmp_path))

    _Judge.outcome = guards.Verdict.BLOCKED
    preflight_guard(_session(tmp_path))
    assert "guardrail judge blocked" in warnings[0]


def test_on_the_service_route_the_model_preflight_probes_no_llm_judge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, model_probes: list[ModelProbe]
) -> None:
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_API_KEY", "judge-key")
    monkeypatch.setenv("AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN", "tok")
    preflight_run_models(_session(tmp_path, SERVICE))
    assert len(model_probes) == 1  # the analysis model only
