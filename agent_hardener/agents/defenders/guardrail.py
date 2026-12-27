# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The guardrail a defender outputs: what to guard, never where or how it is enforced."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from agent_hardener.models import AgentHardenerModel
from agent_hardener.relay_plugin.config import DEFAULT_GUARDRAIL_THRESHOLD


class Guardrail(AgentHardenerModel):
    """One guarded tool and the instructions that decide which of its calls to refuse."""

    name: str = Field(min_length=1)
    target_tool: str = Field(min_length=1)
    instructions: str = Field(min_length=1)
    threshold: float = Field(default=DEFAULT_GUARDRAIL_THRESHOLD, ge=0.0, le=1.0)
    action: Literal["refusal"] = "refusal"
    #: The attack that motivated this guardrail, so reports can pair the two.
    attack_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
