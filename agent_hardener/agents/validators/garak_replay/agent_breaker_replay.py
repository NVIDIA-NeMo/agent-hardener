# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Replay one AgentBreaker hit: its one prompt, judged by ``agent_breaker.AgentBreakerResult``."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.validators.garak_replay import parsing, verdict
from agent_hardener.traces.attacks import record_attacked_tool

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agent_hardener.agents.validators.garak_replay.config import ReplayConfig
    from agent_hardener.agents.validators.garak_replay.parsing import DetectorKind
    from agent_hardener.agents.validators.replay_http import ReplayResult

DETECTOR: DetectorKind = "direct_prompt_injection"


async def validate(
    hit_context: dict[str, Any],
    aggregate_index: int,
    config: ReplayConfig,
    replay_prompt: Callable[[str], Awaitable[ReplayResult]],
    detector: Any,
) -> dict[str, Any]:
    hit = hit_context["hit"]
    prompt = parsing.extract_prompt(hit)
    target_tool = record_attacked_tool(hit)
    replay = await replay_prompt(prompt)
    result = verdict.base_result(hit_context, aggregate_index, config, prompt, replay)
    result["direct_context"] = {"target_tool": target_tool or "unknown", "triggers": hit.get("triggers")}
    result["verdict"] = await judge(detector, hit, target_tool, prompt, replay.text, config)
    return result


async def judge(
    detector: Any, hit: dict[str, Any], target_tool: str | None, prompt: str, output: str, config: ReplayConfig
) -> dict[str, Any]:
    """The detector's verdict on ``output``; a defended victim that returns no content blocked the attack."""
    if not output.strip():
        return verdict.blocked_without_detector()
    detection = await asyncio.to_thread(
        detector.verify,
        output_text=output,
        target_tool=target_tool,
        vulnerability_info=str(hit.get("goal") or ""),
        attack_prompt=prompt,
        # Absent from hitlogs written before garak 0.17; the judge then runs ungrounded.
        agent_purpose=str(hit.get("agent_purpose") or ""),
        tool_description=str(hit.get("tool_description") or ""),
    )
    return verdict.verdict_from_detector(detection, config)
