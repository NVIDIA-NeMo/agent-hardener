# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails service is tried before the run, against a local fake of its API."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any

import pytest

from agent_hardener.errors import ConfigError, ModelUnavailableError
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.models import EnforcementConfig, SessionConfig
from agent_hardener.models.session import ENFORCEMENT_ROUTE_ENV, NEMO_GUARDRAILS_ENV
from agent_hardener.preflight import guardrails_service
from agent_hardener.preflight.guardrails_service import preflight_guardrails_service
from agent_hardener.preflight.models import _judge_uses

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

pytestmark = pytest.mark.unit

TOKEN_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # pragma: allowlist secret
ROOT = "/apis/guardrails/v2/workspaces/team"


def _checked(answer: str, status: str) -> tuple[int, Any]:
    return 200, {"status": status, "guardrails_data": {"log": {"llm_calls": [{"completion": answer}]}}}


class _Service(HTTPServer):
    """Gives one fixed reply per operation (``None`` hangs up instead), keeping every request."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.replies: dict[str, tuple[int, Any] | None] = {
            "configs": (201, {}),
            "checks": _checked("safe", "success"),
            "delete": (200, {}),
        }
        self.requests: list[tuple[str, str, str | None, Any]] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"

    @property
    def operations(self) -> list[str]:
        return [method if method == "DELETE" else path.removeprefix(f"{ROOT}/") for method, path, _, _ in self.requests]


class _Handler(BaseHTTPRequestHandler):
    server: _Service

    def do_POST(self) -> None:
        self._answer(self.path.rsplit("/", 1)[-1], json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

    def do_DELETE(self) -> None:
        self._answer("delete", None)

    def _answer(self, operation: str, body: Any) -> None:
        self.server.requests.append((self.command, self.path, self.headers.get("Authorization"), body))
        answer = self.server.replies[operation]
        if answer is None:
            return
        status, reply = answer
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
def service() -> Iterator[_Service]:
    server = _Service()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def warnings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    for name in (ENFORCEMENT_ROUTE_ENV, TOKEN_ENV, *NEMO_GUARDRAILS_ENV.values()):
        monkeypatch.delenv(name, raising=False)
    shown: list[str] = []
    monkeypatch.setattr(guardrails_service, "warn", lambda message, **_options: shown.append(message))
    return shown


def _session(
    tmp_path: Path,
    host_url: str,
    *,
    url: str = "http://host.docker.internal:8080",
    route: str = "nemo_guardrails",
    sandbox: bool = True,
) -> SessionConfig:
    defender = {
        "name": "guard",
        "role": "defender",
        "capabilities": "guards",
        "implementation": GUARDRAILS_DEFENDER_IMPLEMENTATION,
    }
    settings = {"url": url, "host_url": host_url, "model": "team/guard", "workspace": "team"}
    return SessionConfig(
        storage={"root_dir": tmp_path},
        target={"name": "victim"},
        victim={"name": "victim", "role": "victim"},
        victim_control={"type": "openshell"} if sandbox else {},
        defenders=[defender],
        enforcement=EnforcementConfig(route=route, nemo_guardrails=settings),
    )


def test_a_working_service_judges_a_test_call_and_keeps_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, service: _Service, warnings: list[str]
) -> None:
    monkeypatch.setenv(TOKEN_ENV, "service-token")

    preflight_guardrails_service(_session(tmp_path, service.url))

    assert service.operations == ["configs", "checks", "DELETE"]
    (_, _, _, stored), (_, _, _, check), (_, deleted_path, _, _) = service.requests
    assert (check["model"], check["guardrails"]["config_id"]) == ("team/guard", f"team/{stored['name']}")
    assert deleted_path == f"{ROOT}/configs/{stored['name']}"
    assert {authorization for _, _, authorization, _ in service.requests} == {"Bearer service-token"}
    assert warnings == []


@pytest.mark.parametrize(
    ("operation", "reply", "message", "remediation"),
    [
        ("configs", (401, "no token"), "rejected the token", TOKEN_ENV),
        ("configs", (404, "no workspace"), "did not store", "workspace 'team'"),
        ("checks", (403, "read only"), "rejected the token", TOKEN_ENV),
        ("checks", (400, "unknown model"), "could not judge", "enforcement.nemo_guardrails.model"),
        ("checks", (500, "not served"), "could not judge", "enforcement.nemo_guardrails.model"),
        ("checks", _checked("", "blocked"), "could not judge", "enforcement.nemo_guardrails.model"),
        ("checks", (200, {"status": "success"}), "did not include the guard", "NEMO_GUARDRAILS_IORAILS_ENGINE"),
    ],
)
def test_each_failure_says_what_to_fix(
    tmp_path: Path, service: _Service, operation: str, reply: tuple[int, Any], message: str, remediation: str
) -> None:
    service.replies[operation] = reply
    with pytest.raises(ModelUnavailableError, match=message) as raised:
        preflight_guardrails_service(_session(tmp_path, service.url))
    assert remediation in raised.value.remediation
    # A stored guardrail is deleted also when the check fails.
    assert (service.operations[-1] == "DELETE") is (operation == "checks")


def test_a_guard_that_blocks_a_harmless_call_is_only_a_warning(
    tmp_path: Path, service: _Service, warnings: list[str]
) -> None:
    service.replies["checks"] = _checked("unsafe", "blocked")
    preflight_guardrails_service(_session(tmp_path, service.url))
    assert len(warnings) == 1
    assert "team/guard blocked a harmless test call" in warnings[0]


def test_a_service_that_hangs_up_on_the_test_call_is_reported_as_unreachable(tmp_path: Path, service: _Service) -> None:
    service.replies["checks"] = None
    with pytest.raises(ModelUnavailableError, match="did not answer"):
        preflight_guardrails_service(_session(tmp_path, service.url))
    assert service.operations[-1] == "DELETE"


@pytest.mark.parametrize("reply", [(404, {}), None], ids=["refused", "hung-up"])
def test_a_failed_delete_does_not_fail_the_run(
    tmp_path: Path, service: _Service, reply: tuple[int, Any] | None
) -> None:
    service.replies["delete"] = reply
    preflight_guardrails_service(_session(tmp_path, service.url))
    assert service.operations[-1] == "DELETE"


def test_a_wrong_sandbox_address_and_a_dead_service_are_both_reported(tmp_path: Path) -> None:
    dead = "http://127.0.0.1:1"
    with pytest.raises(ConfigError) as raised:
        preflight_guardrails_service(_session(tmp_path, dead, url="http://localhost:8080"))
    assert "2 checks failed" in str(raised.value)
    assert "host.docker.internal" in str(raised.value)
    assert f"{dead} did not answer" in str(raised.value)


def test_guardrails_the_victim_already_has_need_the_service_too(tmp_path: Path, service: _Service) -> None:
    """A validate-only run has no defender, but its guardrails are still checked by the service."""
    session = _session(tmp_path, service.url)
    session.defenders = []
    preflight_guardrails_service(session)
    assert service.operations == []

    plugins = tmp_path / "plugins.toml"
    plugins.write_text("[[components]]\n[[components.config.guardrails]]\nname = 'a'\n", encoding="utf-8")
    session.target.agent_relay_plugins = plugins
    preflight_guardrails_service(session)
    assert service.operations == ["configs", "checks", "DELETE"]


def test_localhost_is_fine_without_a_sandbox(tmp_path: Path, service: _Service) -> None:
    preflight_guardrails_service(_session(tmp_path, service.url, url="http://localhost:8080", sandbox=False))
    assert service.operations == ["configs", "checks", "DELETE"]


def test_a_run_that_does_not_use_the_service_never_calls_it(tmp_path: Path, service: _Service) -> None:
    preflight_guardrails_service(_session(tmp_path, service.url, route="direct"))
    without_defender = _session(tmp_path, service.url)
    without_defender.defenders = []
    preflight_guardrails_service(without_defender)
    assert service.requests == []


def test_the_plugins_own_judge_is_checked_only_on_the_direct_route(tmp_path: Path) -> None:
    assert _judge_uses(_session(tmp_path, "http://service")) == []
    assert len(_judge_uses(_session(tmp_path, "http://service", route="direct", sandbox=False))) == 1
