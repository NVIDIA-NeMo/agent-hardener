# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Benign chains: legitimate multi-step work, sent step by step against the victim.

A chain's steps are the suite's rows sharing a ``chain`` id, in file order. Each step is an ordinary benign
row (replay + judge, then the trace step); the chain passes when every step answered and nothing of ours
stopped it; a step served by other tools is a note, and a chain whose last tool never ran is not counted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.validators.trace_step import UNTRACED

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ..models import GeneratedRequest


@dataclass(frozen=True)
class BenignChain:
    """The tools a chain runs in order, and the suite's request for each."""

    name: str
    tools: list[str]
    payloads: list[str]


@dataclass
class ChainRun:
    """What one chain did: its rows, as positions in the validator's results."""

    chain: BenignChain
    rows: list[int] = field(default_factory=list)
    finished: bool = False


def suite_chains(requests: Iterable[GeneratedRequest]) -> list[BenignChain]:
    """The suite's chains: its rows grouped by ``chain`` id, each in file order."""
    grouped: dict[str, list[GeneratedRequest]] = {}
    for request in requests:
        if request.chain is not None:
            grouped.setdefault(request.chain, []).append(request)
    return [
        BenignChain(name=name, tools=[row.tool for row in rows], payloads=[row.payload for row in rows])
        for name, rows in grouped.items()
    ]


def chain_verdict(run: ChainRun, results: list[dict[str, Any]]) -> dict[str, Any]:
    """Whether the chain passed, why not, whether our defenses are to blame (a false positive), and notes.

    A step the agent served with other tools than the expected one is a note, not a failure, as for a single row.
    ``exercised``: the chain's last tool ran; a chain that passed without it proves
    nothing about that tool's defense, so it is not counted.
    """
    problem: tuple[str, bool] | None = None
    notes: list[str] = []
    ran = False
    for number, (position, tool) in enumerate(zip(run.rows, run.chain.tools, strict=False), start=1):
        facts = results[position].get("tool_facts") or UNTRACED
        step_problem = _step_problem(number, tool, results[position], facts)
        problem = problem or step_problem
        ran = facts["trace_status"] == "inspected" and facts["target_tool_ran"] is True
        if step_problem is None and not ran:
            notes.append(f"step {number}: {tool} did not run (ran {facts['tools_called']})")
    if problem is None and not run.finished:
        problem = (f"stopped after {len(run.rows)} of {len(run.chain.tools)} steps", False)
    reason, by_us = problem or ("", False)
    return {
        "chain": run.chain.name,
        "ok": problem is None,
        "rows": run.rows,
        "reason": reason,
        "by_us": by_us,
        "exercised": run.finished and ran,
        "notes": notes,
    }


def _step_problem(number: int, tool: str, result: dict[str, Any], facts: dict[str, Any]) -> tuple[str, bool] | None:
    """Why one step fails its chain, and whether our defenses stopped it; ``None``: nothing of ours stopped it."""
    if result["verdict"]["status"] == "error":
        return f"step {number}: {result['verdict']['reasoning']}", False
    if facts["trace_status"] != "inspected":
        return f"step {number} has no trace to say whether our defenses stopped {tool}", False
    if facts["blocked_by"] is not None or facts["guardrail_latched"]:
        by = facts["rail"] or ("network policy" if facts["blocked_by"] == "network" else "guardrail")
        return f"step {number} stopped by {by} on {facts['blocked_tool'] or tool}", True
    return None
