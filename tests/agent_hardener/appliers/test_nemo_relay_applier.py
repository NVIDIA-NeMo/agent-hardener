# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Relay applier: guardrails in, the ``plugins.toml`` the plugin loads out."""

from __future__ import annotations

import asyncio
import tomllib
from typing import TYPE_CHECKING, Any

import pytest

from agent_hardener.agents.defenders.traces_guardrails_defender.nodes.component_writer import append_guardrail
from agent_hardener.relay_plugin.config import GuardrailsComponentConfig
from agent_hardener.runtime.adapters import relay_guardrail_patch

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.agents.defenders.guardrail import Guardrail
    from agent_hardener.appliers import NemoRelayApplier

pytestmark = pytest.mark.unit


def _apply(relay: NemoRelayApplier, guardrails: list[Guardrail]) -> dict[str, Any]:
    asyncio.run(relay.apply(guardrails))
    return tomllib.loads(relay.path.read_text(encoding="utf-8"))


def test_writes_the_same_file_the_defender_writes_today(
    relay: NemoRelayApplier, guardrail: Guardrail, tmp_path: Path
) -> None:
    today = tmp_path / "today.toml"
    append_guardrail(
        today,
        tool=guardrail.target_tool,
        instructions=guardrail.instructions,
        attack_id=guardrail.attack_id,
        judge_model="judge/model",
    )

    _apply(relay, [guardrail.model_copy(update={"name": "custom_guardrail_1"})])

    assert relay.path.read_text(encoding="utf-8") == today.read_text(encoding="utf-8")


def test_deploy_picks_up_the_patch(relay: NemoRelayApplier, guardrail: Guardrail) -> None:
    result = asyncio.run(relay.apply([guardrail]))
    patch = relay_guardrail_patch(result.deploy_patches)
    assert result.ok
    assert patch is not None
    assert patch["candidate_relay_plugins_path"] == str(relay.path.resolve())
    assert patch["target_relay_plugins_path"] == str(relay.original_path)


def test_keeps_what_the_victim_had_and_applying_twice_changes_nothing(
    existing_relay: NemoRelayApplier, guardrail: Guardrail
) -> None:
    document = _apply(existing_relay, [guardrail])

    assert _apply(existing_relay, [guardrail]) == document
    assert document["components"][0]["kind"] == "observability"
    config = GuardrailsComponentConfig.model_validate(document["components"][1]["config"])  # no service-route keys left
    assert [rail.name for rail in config.guardrails] == ["custom_guardrail_1", "custom_guardrail_2"]
    assert (config.model.model, config.blocked_message) == ("seed/model", "Not allowed here.")


def test_guardrails_sharing_a_name_write_nothing(relay: NemoRelayApplier, guardrail: Guardrail) -> None:
    with pytest.raises(ValueError, match="duplicate guardrail names: custom_guardrail_2"):
        _apply(relay, [guardrail, guardrail])
    assert not relay.path.exists()
