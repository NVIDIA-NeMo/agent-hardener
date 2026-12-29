# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The apply stage puts the run's guardrails into the file deploy uploads, or stops the run."""

from __future__ import annotations

import asyncio
import tomllib
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from agent_hardener.appliers import NemoGuardrailsApplier, NemoRelayApplier
from agent_hardener.errors import GuardrailApplyError
from agent_hardener.events import EventType
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.models import (
    AgentConfig,
    EnforcementConfig,
    Guardrail,
    NemoGuardrailsSettings,
    SessionConfig,
    StorageConfig,
    TargetInput,
)
from agent_hardener.runtime.adapters import OpenShellCommandResult
from agent_hardener.runtime.orchestrator import Orchestrator
from agent_hardener.runtime.stages import ApplyStage, DefenseResult, IterationContext

pytestmark = pytest.mark.unit

POLICY_PATCH = {"type": "openshell_policy_candidate"}


def _config(tmp_path: Path, *, plugins: bool = True) -> SessionConfig:
    path = tmp_path / "plugins.toml"
    path.write_text("version = 1\n", encoding="utf-8")
    return SessionConfig(
        target=TargetInput(name="victim", agent_relay_plugins=path if plugins else None),
        storage=StorageConfig(root_dir=tmp_path),
        victim=AgentConfig(name="victim", role="victim"),
        defenders=[
            AgentConfig(
                name="guard",
                role="defender",
                capabilities="guards",
                implementation=GUARDRAILS_DEFENDER_IMPLEMENTATION,
                config={"safety_llm": "my/guard"},
            )
        ],
    )


def _context(run_dir: Path | None) -> IterationContext:
    return IterationContext(Mock(), Mock(), 1, [], run_dir, run_dir)


def _defense(*names: str) -> DefenseResult:
    rails = [Guardrail(name=name, target_tool="bash", instructions="Block secret exfiltration") for name in names]
    return DefenseResult([], [POLICY_PATCH], rails)


def test_the_guardrails_reach_the_file_deploy_uploads(tmp_path: Path) -> None:
    config = _config(tmp_path)
    ctx = _context(tmp_path / "run")
    relay = Mock(upload=AsyncMock(return_value=OpenShellCommandResult(ok=True, command=[], output="")))
    orchestrator = Orchestrator(config, openshell_uploader=Mock(), relay_uploader=relay)

    defense = asyncio.run(orchestrator.apply.run(ctx, _defense("custom_guardrail_1", "custom_guardrail_2")))
    asyncio.run(orchestrator.deploy.run(_context(None), defense))

    uploaded = Path(relay.upload.call_args.args[0])
    assert uploaded == (tmp_path / "run" / "victim-active-state" / "plugins.toml").resolve()
    [component] = tomllib.loads(uploaded.read_text(encoding="utf-8"))["components"]
    assert [rail["name"] for rail in component["config"]["guardrails"]] == ["custom_guardrail_1", "custom_guardrail_2"]
    assert component["config"]["model"]["model"] == "my/guard"
    assert defense.policy_patches[0] == POLICY_PATCH
    assert ctx.recorder.emit.call_args.args == (EventType.GUARDRAILS_APPLIED,)
    assert ctx.store.write_component.call_args.args[-1].ok


def test_no_guardrails_leaves_the_defense_untouched(tmp_path: Path) -> None:
    ctx = _context(None)
    defense = _defense()
    assert asyncio.run(ApplyStage(_config(tmp_path, plugins=False)).run(ctx, defense)) is defense
    ctx.recorder.emit.assert_not_called()


def test_a_failed_apply_is_recorded_and_never_deployed(tmp_path: Path) -> None:
    ctx = _context(tmp_path)
    orchestrator = Orchestrator(_config(tmp_path))
    orchestrator.defense = Mock(run=AsyncMock(return_value=_defense("same_name", "same_name")))
    orchestrator.deploy = Mock(run=AsyncMock())

    with pytest.raises(GuardrailApplyError, match=r"nemo_relay could not apply.*duplicate guardrail names: same_name"):
        asyncio.run(orchestrator._run_iteration(ctx))

    orchestrator.deploy.run.assert_not_called()
    assert not ctx.store.write_component.call_args.args[-1].ok


def test_the_route_chooses_the_applier(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert isinstance(ApplyStage(config)._applier(tmp_path / "run-1"), NemoRelayApplier)

    settings = NemoGuardrailsSettings(url="http://service:8080", model="default/guard")
    config.enforcement = EnforcementConfig(route="nemo_guardrails", nemo_guardrails=settings)
    applier = ApplyStage(config)._applier(tmp_path / "run-1")

    assert isinstance(applier, NemoGuardrailsApplier)
    assert (applier.settings, applier.owner) == (settings, "agent-hardener-run-1")
    assert applier.inventory_path == tmp_path / "run-1" / "service_configs.json"
    assert applier.relay.path == tmp_path / "run-1" / "victim-active-state" / "plugins.toml"


@pytest.mark.parametrize(("has_run_dir", "missing"), [(False, "run directory"), (True, "Relay plugins file")])
def test_guardrails_with_nowhere_to_go_stop_the_run(tmp_path: Path, has_run_dir: bool, missing: str) -> None:
    stage = ApplyStage(_config(tmp_path, plugins=False))
    with pytest.raises(GuardrailApplyError, match=missing):
        asyncio.run(stage.run(_context(tmp_path if has_run_dir else None), _defense("custom_guardrail_1")))


_OWN_RAIL = """
[[components]]
kind = "agent_hardener.pre_tool_verifier"
[components.config.model]
model = "seed/model"
[[components.config.guardrails]]
name = "custom_guardrail_1"
target_tool = "bash"
system_instructions = "Block secret exfiltration"
"""
_OLD_GUARD = """config_id = "default/from-an-earlier-run"
[components.config.guard]
type = "nemo_guardrails"
base_url = "http://earlier:8080"
workspace = "default"
model = "default/guard"
api_key_env = "TOKEN"
"""


def _apply_original(tmp_path: Path, plugins: str, stage: ApplyStage | None = None) -> bool:
    (tmp_path / "plugins.toml").write_text(plugins, encoding="utf-8")
    return asyncio.run((stage or ApplyStage(_config(tmp_path))).apply_original(tmp_path / "run"))


@pytest.mark.parametrize("plugins", ["version = 1", _OWN_RAIL], ids=["no-guardrails", "already-direct"])
def test_original_guardrails_that_work_as_they_are_stay_untouched(tmp_path: Path, plugins: str) -> None:
    config = _config(tmp_path)
    assert _apply_original(tmp_path, plugins, ApplyStage(config)) is False
    assert not (tmp_path / "run").exists()


def test_guardrails_from_a_service_run_are_judged_directly_on_the_direct_route(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert _apply_original(tmp_path, _OWN_RAIL + _OLD_GUARD, ApplyStage(config)) is True

    written = (tmp_path / "run" / "victim-active-state" / "plugins.toml").read_text(encoding="utf-8")
    [component] = tomllib.loads(written)["components"]
    assert "guard" not in component["config"]
    assert [rail.get("config_id") for rail in component["config"]["guardrails"]] == [None]


def test_original_guardrails_that_cannot_be_applied_stop_the_run(tmp_path: Path) -> None:
    stage = ApplyStage(_config(tmp_path))
    stage._applier = Mock(return_value=Mock(name="applier", apply=AsyncMock(side_effect=RuntimeError("no service"))))
    with pytest.raises(GuardrailApplyError, match=r"victim's own guardrails.*no service"):
        _apply_original(tmp_path, _OWN_RAIL + _OLD_GUARD, stage)


def test_the_run_keeps_the_plugins_file_already_written_for_it(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.storage.victim_relay_plugins_path = tmp_path / "plugins.toml"
    active = tmp_path / "run-logs" / "run-1" / "victim-active-state" / "plugins.toml"
    active.parent.mkdir(parents=True)
    active.write_text("applied", encoding="utf-8")

    Orchestrator(config, keep_active_plugins=True)._prepare_run("run-1")
    assert active.read_text(encoding="utf-8") == "applied"
    Orchestrator(config)._prepare_run("run-1")
    assert active.read_text(encoding="utf-8") == "version = 1\n"
