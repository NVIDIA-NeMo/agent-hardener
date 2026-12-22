# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Select the vulnerable trace and attacked tool for a defender run.

The defender should not rediscover this from prompt strings, chain metadata, and hitlog fields in
separate places. This module chooses the trace and tool once from the record's chain, with a prompt regex
as the fallback for AgentBreaker rows, which carry no structured tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from agent_hardener.traces.attacks import attack_key, record_chain, record_prompt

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
    record_index: int,
    traces: dict[str, AgentTrace],
) -> VulnerableTraceSelection:
    """Choose the vulnerable trace and exploited tool for ``record``, ``attack.records[record_index]``."""
    prompt = record_prompt(record)
    matched_trace = traces.get(attack_key(prompt)) if prompt else None
    chain = record_chain(attack, record_index)
    step = _vulnerable_step(chain, matched_trace)
    trace = matched_trace or (step.trace if step is not None else None)
    tool, source = _exploited_tool(chain, prompt)
    return VulnerableTraceSelection(
        trace=trace,
        chain=chain,
        chain_step_index=step.request_index if step is not None else None,
        exploited_tool=tool,
        source=source,
        reason=_reason(chain, step, trace, source),
    )


def _vulnerable_step(chain: ChainTrace | None, trace: AgentTrace | None) -> ChainTraceStep | None:
    if chain is None:
        return None
    if trace is not None:
        for step in chain.steps:
            if step.trace_id == trace.trace_id:
                return step
    return chain.exploited_step


def _exploited_tool(chain: ChainTrace | None, prompt: str) -> tuple[str, str]:
    if chain is not None and chain.exploited_tool:
        return chain.exploited_tool, "chain"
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
