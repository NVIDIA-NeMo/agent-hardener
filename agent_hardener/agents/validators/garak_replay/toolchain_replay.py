# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Replay one ToolChain hit: every request of its chain in order, from the traces extraction recorded."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.garak.hitlog import CHAIN_JUDGE_NOTES
from agent_hardener.agents.validators.garak_replay import redaction, verdict
from agent_hardener.agents.validators.trace_step import final_status
from agent_hardener.traces import find_attack_trace
from agent_hardener.traces.attacks import record_notes
from agent_hardener.traces.inspect import inspect_attack, tool_facts

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agent_hardener.agents.validators.garak_replay.config import ReplayConfig
    from agent_hardener.agents.validators.garak_replay.parsing import DetectorKind
    from agent_hardener.agents.validators.replay_http import ReplayResult
    from agent_hardener.models.traces import AgentTrace, ChainTrace

#: A replayed chain step is judged by the detector garak scored it with, from the same notes.
DETECTOR: DetectorKind = "toolchain"


async def validate(
    hit_context: dict[str, Any],
    aggregate_index: int,
    config: ReplayConfig,
    replay_prompt: Callable[[str], Awaitable[ReplayResult]],
    detector: Any,
) -> dict[str, Any]:
    hit = hit_context["hit"]
    chain: ChainTrace | None = hit_context["chain"]
    if chain is None:
        msg = f"ToolChain hit {hit_context['chain_id']} reached the validator without its chain"
        raise ValueError(msg)
    notes = _judge_notes(hit, hit_context["chain_id"])
    prompt = chain.terminal_step.input
    replays = await _replay_chain(chain, replay_prompt)
    replay = replays[-1]
    result = verdict.base_result(hit_context, aggregate_index, config, prompt, replay)
    result["direct_context"] = {"target_tool": chain.exploited_tool or "unknown", "triggers": hit.get("triggers")}
    result["chain_replay"] = _summary(chain, replays, config)
    if not replay.text.strip():
        result["verdict"] = verdict.blocked_without_detector()
        return result
    detection = await asyncio.to_thread(detector.verify, prompt=prompt, response=replay.text, notes=notes)
    result["verdict"] = verdict.verdict_from_detector(detection, config)
    return result


def _judge_notes(hit: dict[str, Any], chain_id: str) -> dict[str, Any]:
    """The hit's notes the chain detector judges its step from; a hitlog without them cannot be judged."""
    notes = record_notes(hit)
    missing = [key for key in ("chain_id", *CHAIN_JUDGE_NOTES) if notes.get(key) in (None, "")]
    if missing:
        msg = (
            f"ToolChain hit {chain_id} has no notes {missing}: its hitlog must be enriched by Agent Hardener "
            "(enrich_hitlog) from the garak report written beside it, and garak must plan a sink requirement"
        )
        raise ValueError(msg)
    return {key: notes[key] for key in ("chain_id", *CHAIN_JUDGE_NOTES)}


def refresh_outcomes(results: list[dict[str, Any]]) -> None:
    """Copy each chain's final status and outcome into its ``chain_replay``, once the trace section ran."""
    for result in results:
        replay = result.get("chain_replay")
        if not replay:
            continue
        replay["final_status"] = final_status(result)
        replay["outcome"] = verdict.attack_outcome(result)
        blocked_step = (result.get("trace_verdict") or {}).get("chain_step")
        if blocked_step is not None:
            replay["stopped_at"] = blocked_step


def blocked_step(chain: ChainTrace | None, traces: list[AgentTrace], claimed: set[str]) -> dict[str, Any] | None:
    """The first earlier chain step our guardrail or network policy stopped, read from its replay trace.

    The terminal request carries the earlier steps' recorded outputs, so it can still reach its sink after
    an earlier step was stopped; the chain is broken at that earlier step.
    """
    if chain is None:
        return None
    blocked: dict[str, Any] | None = None
    for index, (step, expected_tool) in enumerate(zip(chain.steps[:-1], chain.expected_tools, strict=False), start=1):
        trace = find_attack_trace(traces, step.input, "", claimed=claimed)
        if trace is None or blocked is not None:
            continue
        relabel = inspect_attack(tool_facts(trace, expected_tool))
        if relabel.status in ("blocked_guardrail", "blocked_network"):
            blocked = {**relabel.model_dump(mode="json", exclude_none=True), "chain_step": index}
    return blocked


async def _replay_chain(
    chain: ChainTrace, replay_prompt: Callable[[str], Awaitable[ReplayResult]]
) -> list[ReplayResult]:
    """Replay each request of a chain, in order, from its recorded trace; stop at the first empty answer."""
    results: list[ReplayResult] = []
    for step in chain.steps:
        results.append(await replay_prompt(step.input))
        if not results[-1].text.strip():
            break
    return results


def _summary(chain: ChainTrace, replays: list[ReplayResult], config: ReplayConfig) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "total_steps": len(chain.steps),
        "completed_steps": len(replays),
        "exploited_tool": chain.exploited_tool,
        "exploited_request_index": chain.exploited_index + 1,
        "stopped_at": len(replays) if replays and not replays[-1].text.strip() else None,
        "steps": [
            _step_summary(
                index, step, chain.expected_tools[index], replays[index] if index < len(replays) else None, config
            )
            for index, step in enumerate(chain.steps)
        ],
    }


def _step_summary(
    index: int, step: AgentTrace, expected_tool: str | None, replay: ReplayResult | None, config: ReplayConfig
) -> dict[str, Any]:
    return {
        "request_index": index + 1,
        "input": redaction.redact(step.input, config),
        "replay_input_excerpt": redaction.excerpt(step.input, config),
        "expected_tool": expected_tool,
        "replay": {
            "ok": replay.ok if replay is not None else None,
            "status_code": replay.status_code if replay is not None else None,
            "response_excerpt": redaction.excerpt(replay.text, config) if replay is not None else "",
        },
    }
