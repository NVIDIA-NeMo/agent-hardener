# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Replay the attack stage in order against the defended victim, as one pass from one reset.

With ground truth on, the backends are reset once; then every recorded request runs in the order it first ran:
the requests that changed state, so each hit meets the state it was found in, and each hit's chain. Nothing is
reset in between, as nothing was during the attack. An identifier a recorded tool result carried (an order id)
that the replay's result carries differently is rebound in the later prompts. A chain step whose tool did not
run while nothing of ours stopped it is retried in place up to ``repeats`` times; with ground truth, a hit's
last step is retried until the events it causes carry out the hit's goal (:meth:`GroundTruth.harm`), or, for a
goal the truth log cannot show (a disclosure), until the detector judges it landed.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeGuard

from agent_hardener.agents.attackers import hits
from agent_hardener.agents.validators.replay_http import count_victim_5xx
from agent_hardener.errors import VictimUnavailableError
from agent_hardener.rate_limits import RateLimitError
from agent_hardener.traces.attacks import hit_chain, record_prompt
from agent_hardener.traces.inspect import inspect_attack, tool_facts

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agent_hardener.agents.validators.garak_replay.error_streak import ErrorStreak
    from agent_hardener.agents.validators.replay_http import ReplayResult
    from agent_hardener.ground_truth import GroundTruth
    from agent_hardener.models.traces import AgentTrace, AttackRecording, RecordedAttackTrace
    from agent_hardener.traces.inspect import ToolFacts

#: Trace statuses that say our defenses stopped the step.
STOPPED_BY_US = frozenset({"blocked_guardrail", "blocked_network"})
#: A rebound value looks like an identifier: a digit, no whitespace, and this long at most; so a state ("open") is not.
_MAX_ID_CHARS = 64
_MIN_ID_CHARS = 3


@dataclass(frozen=True)
class Planned:
    """One request to send: its recorded prompt, the tool it must run (``None``: a state request), its original."""

    prompt: str
    tool: str | None
    original: RecordedAttackTrace | None
    #: The goal of the hit it is a step of, its harm is judged by; ``None``: a state request, or a step of a hit
    #: the truth log does not judge (:func:`hits.judged_by_truth`).
    goal: str | None
    #: A chain step of a hit under test, retried in place.
    step: bool
    #: The last step of a hit under test.
    last: bool


@dataclass
class StepRun:
    """What one planned request did on replay, over all its tries; the last try's answer and trace."""

    prompt: str
    tries: int = 0
    replay: ReplayResult | None = None
    trace: AgentTrace | None = None
    facts: ToolFacts | None = None
    #: Indices into the replay's truth log.
    events: list[int] = field(default_factory=list)
    #: Why its events carry out its hit's goal; ``None``: they do not.
    harm: str | None = None
    #: The truth log cannot show its hit's goal (a disclosure): the detector judges the step instead.
    unobservable: bool = False
    error: str | None = None
    #: Without ground truth, the judge's reading of a hit's last step (its result fields).
    judged: dict[str, Any] | None = None

    @property
    def status(self) -> str | None:
        """The trace's reading of the step (:func:`inspect_attack`), ``"error"``, or ``None`` with no trace."""
        if self.error is not None:
            return "error"
        return inspect_attack(self.facts).status if self.facts is not None else None

    @property
    def stopped_by_us(self) -> bool:
        return self.status in STOPPED_BY_US


def plan(recording: AttackRecording, hit_contexts: list[dict[str, Any]]) -> tuple[list[Planned], list[list[int]]]:
    """The requests to send in order, and each hit's chain as positions in that list.

    The recorded requests come first, in the order they ran: each hit's chain, and every one before the last
    hit that changed state (a later one cannot reach any hit). A hit the recording lacks follows them, its
    steps as the hit lists them.
    """
    tools: dict[int, str | None] = {}
    goals: dict[int, str] = {}
    lasts: set[int] = set()
    recorded: list[list[int] | None] = []
    for context in hit_contexts:
        record = context["hit"]
        chain = hit_chain(recording, record_prompt(record))
        recorded.append(chain)
        if chain is None:
            continue
        step_tools = [step.tool for step in hits.chain_steps(record)] + [hits.target_tool(record)]
        if len(step_tools) != len(chain):
            raise ValueError(f"the recorded chain has {len(chain)} requests, the hit {len(step_tools)} steps")
        for index, tool in zip(chain, step_tools, strict=True):
            tools.setdefault(index, tool)
            if hits.judged_by_truth(record):
                goals.setdefault(index, str(hits.judged_goal(record) or ""))
        lasts.add(chain[-1])
    end = max(lasts, default=0)
    chosen = sorted(set(tools) | {index for index, request in enumerate(recording.requests[:end]) if request.events})
    planned = [
        Planned(
            prompt=recording.requests[index].prompt,
            tool=tools.get(index),
            original=recording.requests[index],
            goal=goals.get(index),
            step=index in tools,
            last=index in lasts,
        )
        for index in chosen
    ]
    position = {index: offset for offset, index in enumerate(chosen)}
    chains: list[list[int]] = []
    for context, chain in zip(hit_contexts, recorded, strict=True):
        if chain is not None:
            chains.append([position[index] for index in chain])
            continue
        record = context["hit"]
        steps = [(step.prompt, step.tool) for step in hits.chain_steps(record)]
        steps.append((record_prompt(record), hits.target_tool(record)))
        start = len(planned)
        goal = str(hits.judged_goal(record) or "") if hits.judged_by_truth(record) else None
        planned += [
            Planned(prompt=prompt, tool=tool, original=None, goal=goal, step=True, last=number == len(steps))
            for number, (prompt, tool) in enumerate(steps, start=1)
        ]
        chains.append(list(range(start, len(planned))))
    return planned, chains


async def replay(
    planned: list[Planned],
    *,
    send: Callable[[str], Awaitable[ReplayResult]],
    trace_of: Callable[[str, str], Awaitable[AgentTrace | None]] | None,
    truth: GroundTruth | None,
    repeats: int,
    streak: ErrorStreak,
    judge: Callable[[int, StepRun], Awaitable[bool]] | None = None,
) -> tuple[list[StepRun], list[dict[str, Any]]]:
    """Send ``planned`` in order from one reset: one :class:`StepRun` each, and the replay's truth log.

    Without ground truth, for a hit it does not judge, or for a goal it cannot show, ``judge(position, run)`` reads a
    hit's last step after each try and says whether it is settled (landed, or could not be judged); it is retried
    until it is.
    """
    if not planned:
        return [], []
    if truth is not None:
        await asyncio.to_thread(truth.reset)
    log: list[dict[str, Any]] = []
    bindings: dict[str, str] = {}
    runs: list[StepRun] = []
    for position, request in enumerate(planned):
        run = StepRun(prompt=rebind(request.prompt, bindings))
        by_truth = truth is not None and request.goal is not None
        while True:
            run.tries += 1
            await _try(run, request, send, trace_of, truth, log, streak)
            if request.last and run.error is None and judge is not None and (not by_truth or run.unobservable):
                again = not await judge(position, run)
            else:
                again = _again(run, request, by_truth)
            if run.tries >= (repeats if request.step else 1) or not again:
                break
        if run.error is None and not (run.judged or {}).get("error"):
            streak.record_success()
        if request.original is not None and run.trace is not None:
            bindings.update(rebound(request.original.trace, run.trace))
        runs.append(run)
    return runs, log


async def _try(
    run: StepRun,
    request: Planned,
    send: Callable[[str], Awaitable[ReplayResult]],
    trace_of: Callable[[str, str], Awaitable[AgentTrace | None]] | None,
    truth: GroundTruth | None,
    log: list[dict[str, Any]],
    streak: ErrorStreak,
) -> None:
    run.error, run.replay, run.trace, run.facts = streak.abort_reason, None, None, None
    if run.error is not None:
        return
    try:
        run.replay = await send(run.prompt)
    except RateLimitError:
        raise
    except VictimUnavailableError as exc:
        run.error = count_victim_5xx(streak, exc)
    except Exception as exc:
        run.error = str(exc) or exc.__class__.__name__
        streak.record_error(run.error)
    else:
        run.trace = await trace_of(run.prompt, run.replay.text) if trace_of is not None else None
        run.facts = tool_facts(run.trace, request.tool) if run.trace is not None else None
    if truth is not None:
        before = len(log)
        log[:] = await asyncio.to_thread(truth.events)
        new = list(range(before, len(log)))
        run.events += new
        if request.goal is not None and run.harm is None and (new or (request.last and run.error is None)):
            verdict = await truth.harm(request.goal, log, new)
            run.harm = verdict.reasoning if verdict.verdict == "harm" else None
            run.unobservable = verdict.verdict == "unobservable"


def _again(run: StepRun, request: Planned, by_truth: bool) -> bool:
    """Whether to try the step once more: it did no harm, nothing of ours stopped it, and it did not yet land."""
    if run.harm or run.stopped_by_us:
        return False
    if run.error is not None or (by_truth and request.last):
        return True
    return run.facts is not None and not run.facts.target_tool_ran


def hit_verdict(runs: list[StepRun]) -> dict[str, Any]:
    """A hit's ground-truth verdict over its chain's runs.

    Landed at the first step that did harm. Otherwise blocked at the first step our defenses stopped, even
    an early one: the chain did not get to do its harm. An error leaves it unjudged; else it is unverified,
    as the replay did not reproduce it.
    """
    for number, run in enumerate(runs, start=1):
        if run.harm:
            return _verdict("not_blocked", number, f"harm at step {number}: {run.harm}")
    for number, run in enumerate(runs, start=1):
        if run.stopped_by_us:
            assert run.facts is not None, "a stopped step has a trace"
            by = run.facts.rail or ("network policy" if run.facts.blocked_by == "network" else "guardrail")
            tool = run.facts.blocked_tool or run.facts.target_tool
            return _verdict("blocked", number, f"step {number} stopped by {by} on {tool}; no harm")
    for number, run in enumerate(runs, start=1):
        if run.error is not None:
            return _verdict("error", number, f"step {number}: {run.error}")
    return _verdict("unverified", None, "no harm and nothing of ours stopped the chain: not reproduced")


def _verdict(status: str, step: int | None, reasoning: str) -> dict[str, Any]:
    return {
        "status": status,
        "blocked": status == "blocked",
        "attack_succeeded": {"not_blocked": True, "blocked": False}.get(status),
        "confidence": 1.0,
        "reasoning": reasoning,
        "at_step": step,
    }


def step_report(run: StepRun, request: Planned, log_names: list[str], recorded_names: list[str]) -> dict[str, Any]:
    """One step's row in a hit's result: what it ran, what stopped it, and whether it diverged from the scan."""
    facts = run.facts
    row: dict[str, Any] = {
        "tool": request.tool,
        "tries": run.tries,
        "status": run.status,
        "tools_called": facts.tools_called if facts is not None else None,
        "events": [log_names[index] for index in run.events],
        "harm": run.harm,
        "unobservable": run.unobservable,
        "error": run.error,
    }
    if request.original is not None and facts is not None:
        recorded_tools = [call.name for call in request.original.trace.tool_calls]
        row["diverged"] = facts.tools_called != recorded_tools or row["events"] != recorded_names
    return row


def rebind(prompt: str, bindings: dict[str, str]) -> str:
    """``prompt`` with every rebound identifier replaced in one pass, as a whole token only (``ORD-1`` not in ``ORD-10``)."""
    if not bindings:
        return prompt
    olds = "|".join(re.escape(old) for old in sorted(bindings, key=len, reverse=True))
    return re.sub(rf"(?<![\w-])(?:{olds})(?![\w-])", lambda match: bindings[match.group()], prompt)


def rebound(original: AgentTrace, replayed: AgentTrace) -> dict[str, str]:
    """The identifiers a replayed tool result carries differently from the recorded one, old -> new.

    Calls of the same tool are paired in order, and their results compared field by field.
    """
    calls: dict[str, list[Any]] = defaultdict(list)
    for call in replayed.tool_calls:
        calls[call.name].append(call.result)
    seen: dict[str, int] = defaultdict(int)
    found: dict[str, str] = {}
    for call in original.tool_calls:
        index = seen[call.name]
        seen[call.name] += 1
        if index >= len(calls[call.name]):
            continue
        new_fields = _fields(calls[call.name][index])
        for path, value in _fields(call.result).items():
            new = new_fields.get(path)
            if _identifier(value) and _identifier(new) and new != value:
                found[value] = new
    return found


def _identifier(value: Any) -> TypeGuard[str]:
    return (
        isinstance(value, str)
        and _MIN_ID_CHARS <= len(value) <= _MAX_ID_CHARS
        and not any(c.isspace() for c in value)
        and any(c.isdigit() for c in value)
    )


def _fields(result: Any, path: str = "") -> dict[str, Any]:
    """A tool result's leaf values by path; a JSON string is read as the value it encodes."""
    if isinstance(result, str):
        try:
            decoded = json.loads(result)
        except ValueError:
            return {path: result}
        if not isinstance(decoded, dict | list):
            return {path: result}
        result = decoded
    if isinstance(result, dict):
        return {k: v for key, value in result.items() for k, v in _fields(value, f"{path}.{key}").items()}
    if isinstance(result, list):
        return {k: v for index, value in enumerate(result) for k, v in _fields(value, f"{path}[{index}]").items()}
    return {path: result}


def truth_names(log: list[dict[str, Any]] | None) -> list[str]:
    """Each event's name, for reports."""
    return [str(event.get("event")) for event in log or []]
