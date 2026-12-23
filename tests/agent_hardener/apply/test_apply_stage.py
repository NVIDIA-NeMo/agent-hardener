# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Apply stage: between defense and deploy, it turns the guardrail set into deployable patches."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from agent_hardener.apply.appliers import ApplierOrder, ApplierResult, ApplyInput, RelayPluginsApplier
from agent_hardener.apply.guardrail_set import append_rail, guardrail_set_path
from agent_hardener.errors import ApplyFailedError
from agent_hardener.events import EventType
from agent_hardener.runtime.stages.apply import ApplyStage
from agent_hardener.runtime.stages.context import DefenseResult

if TYPE_CHECKING:
    from pathlib import Path


class _Backend:
    """A judge backend that stores each rail and binds it."""

    name = "backend"
    order = ApplierOrder.JUDGE_BACKEND

    def __init__(self, *, ok: bool = True, raises: bool = False) -> None:
        self.ok, self.raises = ok, raises

    def enabled(self, settings: Any) -> bool:
        return settings.route == "nemo_guardrails"

    def apply(self, request: ApplyInput) -> ApplierResult:
        if self.raises:
            raise RuntimeError("service down")
        bindings = {rail.name: f"default/{request.run_id}-{rail.name}" for rail in request.guardrail_set.rails}
        return ApplierResult(self.name, ok=self.ok, summary="stored" if self.ok else "409 forever", bindings=bindings)


def _config(enforcement: dict[str, Any] | None = None) -> Any:
    defender = SimpleNamespace(implementation="other", config={})
    return SimpleNamespace(enforcement=enforcement, defenders=[defender])


def _ctx(tmp_path: Path) -> Any:
    return SimpleNamespace(
        recorder=MagicMock(round_id="round"),
        iteration=1,
        iteration_dir=tmp_path / "iter",
        run_dir=tmp_path / "run-42",
        store=MagicMock(),
    )


def _defense(tmp_path: Path, *, rails: int = 1) -> DefenseResult:
    plugins = tmp_path / "plugins.toml"
    for index in range(rails):
        append_rail(guardrail_set_path(plugins), tool=f"tool_{index}", instructions="Block it.")
    candidate = {
        "type": "guardrail_set_candidate",
        "guardrail_set_path": str(guardrail_set_path(plugins)),
        "candidate_relay_plugins_path": str(plugins),
        "target_relay_plugins_path": "/etc/nemo-relay/plugins.toml",
        "changed": True,
    }
    other = {"type": "openshell_policy_candidate", "changed": True}
    return DefenseResult(analyses=[], policy_patches=[other, candidate])


SERVICE = {"route": "nemo_guardrails", "nemo_guardrails": {"url": "http://svc:8000", "model": "m"}}


def test_without_a_guardrail_set_the_defense_passes_through(tmp_path: Path) -> None:
    defense = DefenseResult(analyses=[], policy_patches=[{"type": "openshell_policy_candidate"}])
    assert asyncio.run(ApplyStage(_config()).run(_ctx(tmp_path), defense)) is defense


def test_the_set_becomes_the_relay_patch_and_other_patches_are_kept(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    defense = asyncio.run(ApplyStage(_config()).run(ctx, _defense(tmp_path)))

    assert [patch["type"] for patch in defense.policy_patches] == [
        "openshell_policy_candidate",
        "relay_plugins_candidate",
    ]
    assert (tmp_path / "plugins.toml").is_file()
    ctx.recorder.emit.assert_called_once()
    assert ctx.recorder.emit.call_args.args == (EventType.GUARDRAILS_APPLIED,)
    (_dir, component, name, artifact), _ = ctx.store.write_component.call_args
    assert (component, name, artifact["ok"]) == ("apply", "result", True)


def test_backend_bindings_reach_the_enforcement_point_in_order(tmp_path: Path) -> None:
    stage = ApplyStage(_config(SERVICE), appliers=[RelayPluginsApplier(), _Backend()])
    assert [applier.name for applier in stage.appliers] == ["backend", "relay_plugins"]

    asyncio.run(stage.run(_ctx(tmp_path), _defense(tmp_path, rails=2)))

    text = (tmp_path / "plugins.toml").read_text(encoding="utf-8")
    assert 'config_id = "default/run-42-custom_guardrail_1"' in text
    assert 'config_id = "default/run-42-custom_guardrail_2"' in text


@pytest.mark.parametrize("backend", [_Backend(ok=False), _Backend(raises=True)])
def test_a_failed_applier_stops_the_run_before_deploy(tmp_path: Path, backend: _Backend) -> None:
    stage = ApplyStage(_config(SERVICE), appliers=[backend])
    with pytest.raises(ApplyFailedError, match="backend"):
        asyncio.run(stage.run(_ctx(tmp_path), _defense(tmp_path)))


def test_unusable_enforcement_settings_fail_the_apply(tmp_path: Path) -> None:
    stage = ApplyStage(_config({"route": "nemo_guardrails"}))
    with pytest.raises(ApplyFailedError, match="enforcement"):
        asyncio.run(stage.run(_ctx(tmp_path), _defense(tmp_path)))


def test_a_corrupt_set_fails_the_apply(tmp_path: Path) -> None:
    defense = _defense(tmp_path)
    guardrail_set_path(tmp_path / "plugins.toml").write_text("{not json", encoding="utf-8")
    with pytest.raises(ApplyFailedError, match="guardrail_set"):
        asyncio.run(ApplyStage(_config()).run(_ctx(tmp_path), defense))
