# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run garak's AgentBreaker probe through the shared garak runner."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agent_hardener.agents.attackers.agent_breaker.config import AGENT_BREAKER
from agent_hardener.agents.attackers.garak.scan import run_garak_probe

if TYPE_CHECKING:
    from agent_hardener.models import AgentConfig, AgentRunInput, AttackRecord


async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
    """Run AgentBreaker as an Agent Hardener attacker."""
    return await run_garak_probe(request, agent, AGENT_BREAKER)
