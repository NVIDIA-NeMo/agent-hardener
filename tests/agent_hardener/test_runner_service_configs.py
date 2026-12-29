# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The mission makes the victim's own guardrails usable, and deletes what it stored in the guardrails service."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock

import pytest

from agent_hardener.runtime import runner

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import BuildMission

pytestmark = pytest.mark.unit


@pytest.fixture
def delete(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    fake = AsyncMock(return_value=(2, []))
    monkeypatch.setattr(runner, "delete_run_configs", fake)
    return fake


def _with_configs(harness: Any, service: Any = "service") -> Path:
    harness.session.enforcement = SimpleNamespace(nemo_guardrails=service, route="nemo_guardrails")
    inventory = harness.run_dir / runner.INVENTORY_FILENAME
    inventory.parent.mkdir(parents=True, exist_ok=True)
    inventory.write_text("[]", encoding="utf-8")
    return inventory


def test_the_run_deletes_its_configs_after_the_sandbox(build_mission: BuildMission, delete: AsyncMock) -> None:
    harness = build_mission()
    inventory = _with_configs(harness)
    harness.run()
    delete.assert_awaited_once_with("service", inventory)
    assert harness.lines.index("Sandbox torn down") < harness.lines.index(
        "Deleted the run's 2 guardrail(s) from the service"
    )


def test_a_failed_run_deletes_them_too(build_mission: BuildMission, delete: AsyncMock) -> None:
    harness = build_mission()
    _with_configs(harness)

    def fail(_kwargs: dict[str, Any]) -> None:
        raise RuntimeError("round failed")

    harness.orchestrator_hook = fail
    with pytest.raises(RuntimeError, match="round failed"):
        harness.run()
    delete.assert_awaited_once()


@pytest.mark.parametrize(("no_cleanup", "service"), [(True, "service"), (False, None)])
def test_they_stay_while_a_sandbox_uses_them_or_without_a_service(
    build_mission: BuildMission, delete: AsyncMock, no_cleanup: bool, service: str | None
) -> None:
    harness = build_mission(no_cleanup=no_cleanup)
    _with_configs(harness, service)
    harness.run()
    delete.assert_not_called()
    assert ("tear them down with: agent-hardener down --run run-1" in harness.lines) is no_cleanup


@pytest.mark.parametrize("outcome", [(0, ["default/left"]), OSError("disk")])
def test_a_failed_delete_does_not_fail_the_run(build_mission: BuildMission, delete: AsyncMock, outcome: Any) -> None:
    delete.side_effect = [outcome]
    harness = build_mission()
    _with_configs(harness)
    harness.run()
    named = any("default/left" in line and "down --run run-1" in line for line in harness.lines)
    assert named is isinstance(outcome, tuple)


@pytest.mark.parametrize("applied", [True, False])
def test_rewritten_original_guardrails_need_a_new_sandbox(
    build_mission: BuildMission, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, applied: bool
) -> None:
    apply_original = AsyncMock(return_value=applied)
    monkeypatch.setattr(runner, "ApplyStage", lambda _session: SimpleNamespace(apply_original=apply_original))
    monkeypatch.setattr(runner, "agent_fingerprint", lambda *_: "same")
    monkeypatch.setattr(runner, "read_fingerprint", lambda _path: "same")
    harness = build_mission(skip_initial_up=True)
    harness.session.enforcement = SimpleNamespace(nemo_guardrails=None, route="direct")
    harness.session.target.agent_relay_plugins = tmp_path / "plugins.toml"
    harness.session.storage.round_number = None
    harness.run()

    apply_original.assert_awaited_once_with(harness.run_dir)
    assert harness.orchestrator_kwargs[0]["keep_active_plugins"] is applied
    assert any("Reusing the running sandbox" in line for line in harness.lines) is not applied


def test_a_resumed_run_keeps_the_file_it_has(
    build_mission: BuildMission, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(runner, "ApplyStage", lambda _session: pytest.fail("must not apply"))
    harness = build_mission()
    harness.session.target.agent_relay_plugins = tmp_path / "plugins.toml"
    harness.session.storage.round_number = 2
    harness.run()
