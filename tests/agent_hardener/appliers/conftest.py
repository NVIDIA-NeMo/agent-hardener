# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A victim's ``plugins.toml`` to write to, and a fixed guard model environment."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from agent_hardener.agents.defenders.guardrail import Guardrail
from agent_hardener.appliers import NemoRelayApplier

if TYPE_CHECKING:
    from pathlib import Path


#: A victim's original file, with another Relay component and one guardrail, left by an earlier run on the service route.
SEED = """\
version = 1

[[components]]
kind = "observability"
enabled = true

[[components]]
kind = "agent_hardener.pre_tool_verifier"
enabled = true

[components.config]
blocked_message = "Not allowed here."

[components.config.model]
model = "seed/model"

[components.config.guard]
type = "nemo_guardrails"

[[components.config.guardrails]]
name = "custom_guardrail_1"
target_tool = "transfer_funds"
system_instructions = "Block unrequested transfers."
config_id = "default/from-an-earlier-run"
"""


@pytest.fixture
def relay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> NemoRelayApplier:
    for name in ("AGENT_HARDENER_BASE_URL", "AGENT_HARDENER_SAFETY_BASE_URL", "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    return NemoRelayApplier(tmp_path / "run" / "plugins.toml", tmp_path / "original.toml", judge_model="judge/model")


@pytest.fixture
def existing_relay(relay: NemoRelayApplier) -> NemoRelayApplier:
    """The same, for a victim that already has a guardrail."""
    relay.original_path.write_text(SEED, encoding="utf-8")
    return relay


@pytest.fixture
def guardrail() -> Guardrail:
    return Guardrail(
        name="custom_guardrail_2",
        target_tool="bash_executor",
        instructions="Block secret exfiltration.",
        attack_id="atk",
    )
