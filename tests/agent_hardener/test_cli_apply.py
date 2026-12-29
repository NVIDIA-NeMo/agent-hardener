# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""``agent-hardener apply`` and ``down --run``, against a fake of the NeMo Guardrails service."""

from __future__ import annotations

import json
import tomllib
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from typer.testing import CliRunner, Result

from agent_hardener.appliers import nemo_guardrails_applier
from agent_hardener.cli import app, lifecycle
from agent_hardener.models import NemoGuardrailsSettings
from agent_hardener.openshell.config import OpenShellCommandResult
from agent_hardener.preflight import guardrails_service

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

TOKEN_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # pragma: allowlist secret
PLUGINS = """\
[[components]]
kind = "observability"

[[components]]
kind = "agent_hardener.pre_tool_verifier"
[components.config.model]
model = "seed/model"
[components.config.guard]
type = "nemo_guardrails"
base_url = "http://host.docker.internal:8080"
workspace = "default"
model = "default/guard"
api_key_env = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"
[[components.config.guardrails]]
name = "custom_guardrail_1"
target_tool = "bash"
system_instructions = "Block secret exfiltration."
config_id = "default/agent-hardener-run-1-custom-guardrail-1"
"""


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Every request to the service, which accepts them all unless told otherwise."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(422 if b"reject me" in request.content else 200, json={})

    real = nemo_guardrails_applier._client
    monkeypatch.setattr(
        nemo_guardrails_applier, "_client", lambda settings, _transport: real(settings, httpx.MockTransport(answer))
    )
    monkeypatch.setattr(guardrails_service, "require_working_service", lambda _service: None)
    monkeypatch.setenv(TOKEN_ENV, "service-token")
    return seen


@pytest.fixture
def plugins(tmp_path: Path) -> Path:
    path = tmp_path / "plugins.toml"
    path.write_text(PLUGINS, encoding="utf-8")
    return path


def _apply(plugins: Path, *options: str, name: str = "my-agent") -> Result:
    command = ["apply", str(plugins), "--url", "https://guardrails.prod", "--model", "prod/guard", "--name", name]
    return CliRunner().invoke(app, [*command, *options])


def test_it_stores_the_guardrails_under_a_lasting_name_and_updates_the_file(
    plugins: Path, requests: list[httpx.Request]
) -> None:
    result = _apply(plugins)

    assert result.exit_code == 0, result.output
    [request] = requests
    assert request.url == "https://guardrails.prod/apis/guardrails/v2/workspaces/default/configs"
    assert json.loads(request.content)["name"] == "my-agent-custom-guardrail-1"
    text = plugins.read_text(encoding="utf-8")
    other, component = tomllib.loads(text)["components"]
    assert other == {"kind": "observability"}
    assert component["config"]["guard"]["base_url"] == "https://guardrails.prod"
    assert component["config"]["guard"]["model"] == "prod/guard"
    [rail] = component["config"]["guardrails"]
    assert rail["config_id"] == "default/my-agent-custom-guardrail-1"
    assert "service-token" not in text


def test_output_leaves_the_given_file_alone(plugins: Path, requests: list[httpx.Request], tmp_path: Path) -> None:
    output = tmp_path / "prod" / "plugins.toml"
    result = _apply(plugins, "--output", str(output), "--host-url", "http://localhost:9000")

    assert result.exit_code == 0, result.output
    assert plugins.read_text(encoding="utf-8") == PLUGINS
    assert "https://guardrails.prod" in output.read_text(encoding="utf-8")
    assert requests[0].url.host == "localhost"


def test_a_rejected_guardrail_changes_no_file(plugins: Path, requests: list[httpx.Request]) -> None:
    text = PLUGINS.replace("Block secret exfiltration.", "reject me")
    plugins.write_text(text, encoding="utf-8")
    result = _apply(plugins)

    assert result.exit_code == 1
    assert "HTTP 422" in result.output
    assert plugins.read_text(encoding="utf-8") == text
    assert len(requests) == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [(None, "does not exist"), ("not [toml", "is not valid TOML"), ("version = 1", "has no guardrails to apply")],
)
def test_an_unusable_file_is_refused(
    plugins: Path, requests: list[httpx.Request], text: str | None, message: str
) -> None:
    plugins.unlink()
    if text is not None:
        plugins.write_text(text, encoding="utf-8")
    result = _apply(plugins)
    assert result.exit_code == 1
    assert message in " ".join(result.output.split())
    assert requests == []


@pytest.mark.parametrize("name", ["My-Agent", "1agent", "my--agent", "my_agent", "a" * 41])
def test_a_name_the_service_would_not_take_is_refused(plugins: Path, requests: list[httpx.Request], name: str) -> None:
    assert _apply(plugins, name=name).exit_code == 2
    assert requests == []


@pytest.fixture
def down(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run ``down`` with a fake sandbox, for a run that left one config behind."""
    run_dir = tmp_path / "run-logs" / "run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "service_configs.json").write_text('[{"workspace": "default", "name": "left"}]', encoding="utf-8")

    def invoke(*options: str, service: bool = True) -> Result:
        settings = NemoGuardrailsSettings(url="http://service", model="m") if service else None
        session = SimpleNamespace(
            victim_control=None,
            storage=SimpleNamespace(root_dir=tmp_path),
            enforcement=SimpleNamespace(nemo_guardrails=settings),
        )
        torn_down = OpenShellCommandResult(ok=True, command=[], output="")
        monkeypatch.setattr("agent_hardener.config.load_config", lambda _path: session)
        monkeypatch.setattr("agent_hardener.tools.openshell.openshell_config", lambda _c: SimpleNamespace(sandbox="sb"))
        monkeypatch.setattr(
            "agent_hardener.openshell.lifecycle.OpenShellLifecycle", lambda _c: SimpleNamespace(down=lambda: torn_down)
        )
        monkeypatch.setattr(lifecycle, "load_cli_env_file", lambda _path: None)
        return CliRunner().invoke(app, ["down", *options])

    return invoke


def test_down_deletes_what_a_run_left_in_the_service_only_when_asked(down: Any, requests: list[httpx.Request]) -> None:
    assert down().exit_code == 0
    assert requests == []

    result = down("--run", "run-1")
    assert result.exit_code == 0, result.output
    assert [(request.method, request.url.path.rsplit("/", 1)[-1]) for request in requests] == [("DELETE", "left")]
    assert "Deleted 1 guardrail(s)" in result.output


def test_down_for_an_unknown_run_or_service_says_so(down: Any, requests: list[httpx.Request]) -> None:
    assert "There is no run ghost" in down("--run", "ghost").output
    assert "names none" in " ".join(down("--run", "run-1", service=False).output.split())
    assert requests == []
