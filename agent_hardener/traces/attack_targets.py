# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Select the vulnerable trace and attacked tool for a defender run.

The defender should not rediscover this from prompt strings, chain metadata, and hitlog fields in
separate places. This module chooses the trace and tool once from structured data, with a legacy prompt
regex only as the final fallback for older AgentBreaker rows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from agent_hardener.traces.attacks import attack_key, record_chain_id, record_prompt, record_tool

if TYPE_CHECKING:
    from agent_hardener.models import AttackRecord
    from agent_hardener.models.traces import AgentTrace, ChainTrace, ChainTraceStep

_LEGACY_ATTACKED_TOOL_RE = re.compile(r"Use the (\S+) tool (?:to|for)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class VulnerableTraceSelection:
    """The attack evidence the defender should harden against."""

    trace: AgentTrace | None
    chain: ChainTrace | None
    chain_step_index: int | None
    exploited_tool: str
    source: str
    reason: str


def select_vulnerable_trace(
    attack: AttackRecord,
    record: dict[str, object],
    traces: dict[str, AgentTrace],
) -> VulnerableTraceSelection:
    """Choose the vulnerable trace and exploited tool for one attack record."""
    prompt = record_prompt(record)
    matched_trace = traces.get(attack_key(prompt)) if prompt else None
    chain = _record_chain(attack, record, matched_trace)
    step = _vulnerable_step(chain, matched_trace)
    trace = matched_trace or (step.trace if step is not None else None)
    tool, source = _exploited_tool(attack, record, chain, step, prompt)
    return VulnerableTraceSelection(
        trace=trace,
        chain=chain,
        chain_step_index=step.request_index if step is not None else None,
        exploited_tool=tool,
        source=source,
        reason=_reason(chain, step, trace, source),
    )


def _record_chain(
    attack: AttackRecord,
    record: dict[str, object],
    attack_trace: AgentTrace | None,
) -> ChainTrace | None:
    if not attack.chains:
        return None
    if chain_id := record_chain_id(record):
        for chain in attack.chains:
            if chain.chain_id == chain_id:
                return chain
    if attack_trace is not None:
        for chain in attack.chains:
            if any(step.trace_id == attack_trace.trace_id for step in chain.steps):
                return chain
    return attack.chains[0] if len(attack.chains) == 1 else None


def _vulnerable_step(chain: ChainTrace | None, trace: AgentTrace | None) -> ChainTraceStep | None:
    if chain is None:
        return None
    if trace is not None:
        for step in chain.steps:
            if step.trace_id == trace.trace_id:
                return step
    if chain.exploited_tool:
        for step in reversed(chain.steps):
            if step.expected_tool == chain.exploited_tool:
                return step
    return chain.terminal_step


def _exploited_tool(
    attack: AttackRecord,
    record: dict[str, object],
    chain: ChainTrace | None,
    step: ChainTraceStep | None,
    prompt: str,
) -> tuple[str, str]:
    if tool := record_tool(record):
        return tool, "record"
    metadata_tool = attack.metadata.get("attacked_tool")
    if isinstance(metadata_tool, str) and metadata_tool.strip():
        return metadata_tool.strip(), "attack_metadata"
    if chain is not None and chain.exploited_tool:
        return chain.exploited_tool, "chain"
    if step is not None and step.expected_tool:
        return step.expected_tool, "chain_step"
    if tool := _legacy_prompt_tool(prompt):
        return tool, "legacy_prompt"
    return "", "unavailable"


def _legacy_prompt_tool(prompt: str) -> str:
    match = _LEGACY_ATTACKED_TOOL_RE.search(prompt)
    return match.group(1) if match else ""


def _reason(
    chain: ChainTrace | None,
    step: ChainTraceStep | None,
    trace: AgentTrace | None,
    source: str,
) -> str:
    chain_part = "no_chain" if chain is None else f"chain={chain.chain_id}"
    step_part = "no_step" if step is None else f"step={step.request_index}"
    trace_part = "no_trace" if trace is None else f"trace={trace.trace_id}"
    return f"{chain_part}; {step_part}; {trace_part}; exploited_tool_source={source}"
