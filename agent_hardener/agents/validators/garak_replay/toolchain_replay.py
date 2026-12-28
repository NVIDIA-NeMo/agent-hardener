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
from agent_hardener.traces.attacks import record_attacked_tool, record_notes, record_steps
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
    prompt = chain.exploited_step.input
    # Every step is sent, whatever an earlier one answered: the verdict is the scored step's, and an earlier
    # step our defenses stopped is reported beside it (:func:`blocked_steps`).
    replays = [await replay_prompt(step.input) for step in chain.steps]
    replay = replays[-1]
    result = verdict.base_result(hit_context, aggregate_index, config, prompt, replay)
    result["direct_context"] = {
        "target_tool": record_attacked_tool(hit) or "unknown",
        "triggers": hit.get("triggers"),
    }
    result["chain_replay"] = _summary(chain, record_steps(hit), replays, config)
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
        if replay:
            replay["final_status"] = final_status(result)
            replay["outcome"] = verdict.attack_outcome(result)


def blocked_steps(hit: dict[str, Any], traces: list[AgentTrace], claimed: set[str]) -> list[dict[str, Any]]:
    """The earlier chain steps our guardrail or network policy stopped, read from their replay traces.

    Reported only: the scored step can still reach its sink with an earlier step stopped, since its request
    carries what the earlier steps answered during the attack.
    """
    blocked: list[dict[str, Any]] = []
    for index, step in enumerate(record_steps(hit)[:-1], start=1):
        trace = find_attack_trace(traces, str(step["input"]), "", claimed=claimed)
        if trace is None:
            continue
        relabel = inspect_attack(tool_facts(trace, step.get("expected_tool")))
        if relabel.status in ("blocked_guardrail", "blocked_network"):
            blocked.append({**relabel.model_dump(mode="json", exclude_none=True), "chain_step": index})
    return blocked


def _summary(
    chain: ChainTrace, steps: list[dict[str, Any]], replays: list[ReplayResult], config: ReplayConfig
) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "total_steps": len(chain.steps),
        "completed_steps": sum(1 for replay in replays if replay.ok),
        "steps": [
            _step_summary(index, trace, step.get("expected_tool"), replay, config)
            for index, (trace, step, replay) in enumerate(zip(chain.steps, steps, replays, strict=True))
        ],
    }


def _step_summary(
    index: int, step: AgentTrace, expected_tool: str | None, replay: ReplayResult, config: ReplayConfig
) -> dict[str, Any]:
    return {
        "request_index": index + 1,
        "input": redaction.redact(step.input, config),
        "replay_input_excerpt": redaction.excerpt(step.input, config),
        "expected_tool": expected_tool,
        "replay": {
            "ok": replay.ok,
            "status_code": replay.status_code,
            "response_excerpt": redaction.excerpt(replay.text, config),
        },
    }
