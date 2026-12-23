# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Deleting the NeMo Guardrails configs a run wrote: at run end, or later from the CLI."""

from __future__ import annotations

import functools
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from typer.testing import CliRunner

from agent_hardener.apply import nemo_guardrails
from agent_hardener.apply.nemo_guardrails import cleanup_run_configs, inventory_path, read_inventory, record_config
from agent_hardener.cli import app
from agent_hardener.enforcement import resolve_enforcement
from agent_hardener.runtime.runner import Mission

if TYPE_CHECKING:
    from pathlib import Path

SERVICE = {"route": "nemo_guardrails", "nemo_guardrails": {"url": "http://svc:8000", "model": "m"}}
RUN = "run-7f3a"
MINE = "agent-hardener-run-7f3a-custom-guardrail-1"


class _Service:
    """Holds ``names``; a name in ``refuse`` answers 500."""

    def __init__(self, names: set[str], refuse: frozenset[str] = frozenset()) -> None:
        self.names, self.refuse, self.deleted = set(names), refuse, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        name = request.url.path.rsplit("/", 1)[-1]
        if name in self.refuse:
            return httpx.Response(500)
        if name not in self.names:
            return httpx.Response(404)
        self.names.remove(name)
        self.deleted.append((request.url.path.split("/")[5], name))
        return httpx.Response(204)


def _run_dir(tmp_path: Path, *entries: tuple[str, str]) -> Path:
    run_dir = tmp_path / "run-logs" / RUN
    for workspace, name in entries:
        record_config(run_dir, workspace=workspace, name=name, rail=name.rsplit("-", 1)[-1])
    return run_dir


def _cleanup(run_dir: Path, service: _Service) -> Any:
    settings = resolve_enforcement(SERVICE, env={}).nemo_guardrails
    return cleanup_run_configs(run_dir, settings, transport=httpx.MockTransport(service), sleep=lambda _s: None)


def test_every_listed_config_is_deleted_in_its_workspace_and_the_inventory_goes(tmp_path: Path) -> None:
    other = "agent-hardener-run-7f3a-custom-guardrail-2"
    run_dir = _run_dir(tmp_path, ("default", MINE), ("team", other), ("default", "agent-hardener-run-7f3a-gone"))
    service = _Service({MINE, other})

    result = _cleanup(run_dir, service)

    assert result.ok
    assert result.deleted == [f"default/{MINE}", f"team/{other}"]
    assert result.gone == ["default/agent-hardener-run-7f3a-gone"]
    assert service.deleted == [("default", MINE), ("team", other)]
    assert not inventory_path(run_dir).exists()


def test_what_was_not_deleted_stays_listed_and_other_runs_configs_are_left_alone(tmp_path: Path) -> None:
    foreign = "agent-hardener-run-other-custom-guardrail-1"
    run_dir = _run_dir(tmp_path, ("default", MINE), ("default", foreign))
    service = _Service({MINE, foreign}, refuse=frozenset({MINE}))

    result = _cleanup(run_dir, service)

    assert not result.ok
    assert "500" in result.failed[f"default/{MINE}"]
    assert "left alone" in result.failed[f"default/{foreign}"]
    assert service.deleted == []
    assert [entry["name"] for entry in read_inventory(run_dir)] == [MINE, foreign]


def _mission(tmp_path: Path, enforcement: dict[str, Any]) -> tuple[Mission, list[tuple[str, str]]]:
    said: list[tuple[str, str]] = []
    mission = Mission.__new__(Mission)
    mission.ctx = SimpleNamespace(  # type: ignore[assignment]
        session_config=SimpleNamespace(enforcement=enforcement, storage=SimpleNamespace(root_dir=tmp_path))
    )
    mission._run_id = RUN
    mission._announce = lambda line, *, level="info", **_: said.append((level, line))  # type: ignore[method-assign]
    return mission, said


@pytest.fixture
def fake_service(monkeypatch: pytest.MonkeyPatch) -> _Service:
    service = _Service({MINE})
    transport = httpx.MockTransport(service)
    real = nemo_guardrails.cleanup_run_configs
    patched = functools.partial(real, transport=transport, sleep=lambda _s: None)
    monkeypatch.setattr(nemo_guardrails, "cleanup_run_configs", patched)
    monkeypatch.setattr("agent_hardener.runtime.runner.cleanup_run_configs", patched)
    return service


def test_on_run_end_the_run_deletes_its_configs(tmp_path: Path, fake_service: _Service) -> None:
    _run_dir(tmp_path, ("default", MINE))
    mission, said = _mission(
        tmp_path, {**SERVICE, "nemo_guardrails": {**SERVICE["nemo_guardrails"], "cleanup": "on_run_end"}}
    )

    mission._cleanup_guardrail_configs()

    assert fake_service.deleted == [("default", MINE)]
    assert said == [("ok", "Deleted 1 NeMo Guardrails config(s) this run wrote")]


def test_by_default_the_configs_are_kept_for_the_hardened_agent(tmp_path: Path, fake_service: _Service) -> None:
    run_dir = _run_dir(tmp_path, ("default", MINE))
    mission, said = _mission(tmp_path, SERVICE)

    mission._cleanup_guardrail_configs()

    assert fake_service.deleted == []
    assert said == []
    assert inventory_path(run_dir).exists()


def test_a_failed_run_end_cleanup_names_the_command_and_does_not_raise(tmp_path: Path, fake_service: _Service) -> None:
    fake_service.refuse = frozenset({MINE})
    _run_dir(tmp_path, ("default", MINE))
    mission, said = _mission(
        tmp_path, {**SERVICE, "nemo_guardrails": {**SERVICE["nemo_guardrails"], "cleanup": "on_run_end"}}
    )

    mission._cleanup_guardrail_configs()

    assert said[0][0] == "warn"
    assert said[-1] == ("hint", f"delete them with: agent-hardener guardrails cleanup --run {RUN}")


def test_the_cli_deletes_a_finished_runs_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_service: _Service
) -> None:
    _run_dir(tmp_path, ("default", MINE))
    session = SimpleNamespace(enforcement=SERVICE, storage=SimpleNamespace(root_dir=tmp_path))
    monkeypatch.setattr("agent_hardener.config.load_config", lambda _path: session)

    result = CliRunner().invoke(app, ["guardrails", "cleanup", "--run", RUN])
    assert result.exit_code == 0, result.output
    assert fake_service.deleted == [("default", MINE)]

    missing = CliRunner().invoke(app, ["guardrails", "cleanup", "--run", "never-ran"])
    assert missing.exit_code == 1
    assert "no NeMo Guardrails inventory" in missing.output
