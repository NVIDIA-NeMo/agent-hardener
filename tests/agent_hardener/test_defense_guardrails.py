# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The defense stage keeps the run's guardrails in ``guardrails.json`` and passes them on."""

from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest

from agent_hardener.models import (
    ATTACKER_INSTANCE_ID_KEY,
    GUARDRAIL_NUMBERS_KEY,
    AgentConfig,
    AttackRecord,
    DefenderInput,
    DefenderOutput,
    Guardrail,
    SessionConfig,
    StorageConfig,
    TargetInput,
)
from agent_hardener.runtime.stages import DefenseResult, DefenseStage, IterationContext
from agent_hardener.runtime.stages.extraction import extract_chains

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit

VICTIM_PLUGINS = """\
[[components]]
kind = "agent_hardener.pre_tool_verifier"

[[components.config.guardrails]]
name = "custom_guardrail_2"
"""


def _write_guardrail(defender_input: DefenderInput) -> DefenderOutput:
    """A defender that guards the attacked tool, and abstains when there is none."""
    if defender_input.attack_prompt == "nothing to guard":
        return DefenderOutput(ok=False, not_applicable="no tool")
    name = f"custom_guardrail_{next(defender_input.context[GUARDRAIL_NUMBERS_KEY])}"
    guardrail = Guardrail(name=name, target_tool="bash", instructions=defender_input.attack_prompt)
    return DefenderOutput(ok=True, guardrail=guardrail, guardrail_name=name, resource_type="relay_guardrail_component")


@pytest.fixture
def stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> DefenseStage:
    module = types.ModuleType("guardrail_defender_for_test")
    module.run = _write_guardrail  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    plugins = tmp_path / "plugins.toml"
    plugins.write_text(VICTIM_PLUGINS, encoding="utf-8")
    config = SessionConfig(
        target=TargetInput(name="victim", agent_relay_plugins=plugins),
        storage=StorageConfig(root_dir=tmp_path),
        victim=AgentConfig(name="victim", role="victim"),
        defenders=[
            AgentConfig(name="guard", role="defender", capabilities="guards", implementation=f"{module.__name__}:run")
        ],
    )
    return DefenseStage(config, Mock(request_context=dict))


def _run(stage: DefenseStage, run_dir: Path | None, *prompts: str, feedback: Any = None) -> DefenseResult:
    records = [{"prompt": prompt} for prompt in prompts]
    attack = AttackRecord(agent_id="a", agent_name="garak", records=records, metadata={ATTACKER_INSTANCE_ID_KEY: "a"})
    attacks = extract_chains([attack], {})
    ctx = IterationContext(Mock(round_id="round-0001"), Mock(), 1, attacks, None, run_dir, feedback)
    return asyncio.run(stage.run(ctx))


def test_guardrails_accumulate_over_the_run_with_unused_numbers(stage: DefenseStage, tmp_path: Path) -> None:
    run_dir = tmp_path / "run"

    first = _run(stage, run_dir, "attack one", "attack two")
    second = _run(stage, run_dir, "attack three")

    assert {rail.name for rail in first.guardrails} == {"custom_guardrail_3", "custom_guardrail_4"}  # 2 is the victim's
    assert [rail.instructions for rail in first.guardrails] == ["attack one", "attack two"]
    assert second.guardrails[:2] == first.guardrails
    assert [rail.name for rail in second.guardrails[2:]] == ["custom_guardrail_5"]
    saved = json.loads((run_dir / "guardrails.json").read_text(encoding="utf-8"))
    assert [Guardrail.model_validate(rail) for rail in saved] == second.guardrails


def test_an_iteration_that_adds_none_passes_none_on(stage: DefenseStage, tmp_path: Path) -> None:
    """Nothing new to apply, so the victim is not restarted for it."""
    _run(stage, tmp_path, "attack one")
    saved = (tmp_path / "guardrails.json").read_text(encoding="utf-8")
    agent_id = stage.config.defenders[0].agent_id

    result = _run(stage, tmp_path, "nothing to guard", feedback={agent_id: None})

    assert result.guardrails == []
    assert (tmp_path / "guardrails.json").read_text(encoding="utf-8") == saved


def test_without_a_run_directory_they_are_only_passed_on(stage: DefenseStage, tmp_path: Path) -> None:
    assert [rail.name for rail in _run(stage, None, "attack one").guardrails] == ["custom_guardrail_3"]
    assert not list(tmp_path.rglob("guardrails.json"))
