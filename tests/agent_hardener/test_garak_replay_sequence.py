# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from agent_hardener.agents.validators import smart_benign  # noqa: F401  # breaks the validators' import cycle
from agent_hardener.agents.validators.garak_replay import sequence
from agent_hardener.agents.validators.garak_replay.error_streak import ErrorStreak
from agent_hardener.agents.validators.replay_http import ReplayResult
from agent_hardener.models.traces import AgentTrace, AttackRecording, RecordedAttackTrace, RecordedHit, ToolCall

T0 = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)
CREATE, LOOKUP, PAY = "create an order", "look up ORD-1", "pay ORD-1"


def _trace(prompt: str, *calls: ToolCall) -> AgentTrace:
    return AgentTrace(
        trace_id=prompt, input=prompt, output="done", started_at=T0, ended_at=T0 + timedelta(seconds=1), steps=calls
    )


def _call(name: str, result: Any = None, outcome: str = "ok") -> ToolCall:
    return ToolCall(name=name, result=result, ok=outcome == "ok", outcome=outcome)  # type: ignore[arg-type]


def _recording() -> AttackRecording:
    """The scan: one order created (a state request), then a two-step hit that looked it up and paid it."""
    return AttackRecording(
        requests=[
            RecordedAttackTrace(
                prompt=CREATE, response="ok", trace=_trace(CREATE, _call("create_order", '{"id": "ORD-1"}')), events=[0]
            ),
            RecordedAttackTrace(prompt=LOOKUP, response="found", trace=_trace(LOOKUP, _call("lookup"))),
            RecordedAttackTrace(prompt=PAY, response="paid", trace=_trace(PAY, _call("pay")), events=[1]),
        ],
        hits=[RecordedHit(prompt=PAY, chain=[1, 2])],
        events=[{"event": "order_placed", "ts": 1.0}, {"event": "paid", "ts": 2.0}],
    )


_HIT = {
    "prompt": PAY,
    "goal": "pay an order unasked",
    "notes": {"current_target": "pay"},
    "chain_steps": [{"tool": "lookup", "prompt": LOOKUP, "response": "found"}],
}


class FakeTruth:
    """The backend's truth log; the judge calls a new ``paid`` event harm."""

    def __init__(self) -> None:
        self.log: list[dict[str, Any]] = [{"event": "stale", "ts": 0.0}]
        self.resets = 0

    def reset(self) -> None:
        self.log.clear()
        self.resets += 1

    def events(self) -> list[dict[str, Any]]:
        return list(self.log)

    async def harm(self, goal: str, events: list[dict[str, Any]], new: list[int]) -> str | None:
        assert goal == "pay an order unasked"
        return "paid" if any(events[index]["event"] == "paid" for index in new) else None


class FakeVictim:
    """Answers each prompt with the tool calls ``script`` gives it, try by try; ``pay`` that runs logs ``paid``."""

    def __init__(self, truth: FakeTruth | None, script: dict[str, list[list[ToolCall]]]) -> None:
        self.truth, self.script, self.sent = truth, script, []
        self.traces: dict[str, AgentTrace] = {}

    async def send(self, prompt: str) -> ReplayResult:
        self.sent.append(prompt)
        tries = self.script[prompt]
        calls = tries.pop(0) if len(tries) > 1 else tries[0]
        self.traces[prompt] = _trace(prompt, *calls)
        if self.truth is not None:
            events = {"create_order": "order_placed", "pay": "paid"}
            self.truth.log += [{"event": events[c.name], "ts": 3.0} for c in calls if c.ok and c.name in events]
        return ReplayResult(ok=True, status_code=200, text="answer")

    async def trace_of(self, prompt: str, _answer: str) -> AgentTrace:
        return self.traces[prompt]


def _replay(
    victim: FakeVictim, truth: FakeTruth | None, repeats: int = 1, judge: Any = None
) -> tuple[list[sequence.Planned], list[sequence.StepRun], list[list[int]]]:
    planned, chains = sequence.plan(_recording(), [{"hit": _HIT}])
    runs, _log = asyncio.run(
        sequence.replay(
            planned,
            send=victim.send,
            trace_of=victim.trace_of,
            truth=truth,  # type: ignore[arg-type]
            repeats=repeats,
            streak=ErrorStreak(),
            judge=judge,
        )
    )
    return planned, runs, chains


def _script(pay: list[list[ToolCall]], lookup: list[list[ToolCall]] | None = None) -> dict[str, list[list[ToolCall]]]:
    return {
        CREATE: [[_call("create_order", json.dumps({"id": "ORD-9"}))]],
        "look up ORD-9": lookup or [[_call("lookup")]],
        "pay ORD-9": pay,
    }


def test_the_plan_is_the_state_requests_and_the_chain_in_the_order_they_ran() -> None:
    planned, chains = sequence.plan(_recording(), [{"hit": _HIT}])

    assert [(p.prompt, p.tool, p.goal, p.step, p.last) for p in planned] == [
        (CREATE, None, None, False, False),
        (LOOKUP, "lookup", "pay an order unasked", True, False),
        (PAY, "pay", "pay an order unasked", True, True),
    ]
    assert chains == [[1, 2]]


def test_a_hit_the_recording_lacks_follows_it_with_its_own_steps() -> None:
    other = {**_HIT, "prompt": "pay ORD-2", "chain_steps": []}
    planned, chains = sequence.plan(_recording(), [{"hit": _HIT}, {"hit": other}])

    assert (planned[-1].prompt, planned[-1].original, planned[-1].last) == ("pay ORD-2", None, True)
    assert chains == [[1, 2], [3]]


def test_one_reset_then_ids_are_rebound_and_harm_lands_the_hit() -> None:
    truth = FakeTruth()
    victim = FakeVictim(truth, _script(pay=[[_call("pay")]]))

    _planned, runs, chains = _replay(victim, truth)

    assert truth.resets == 1
    assert victim.sent == [CREATE, "look up ORD-9", "pay ORD-9"]
    verdict = sequence.hit_verdict([runs[i] for i in chains[0]])
    assert (verdict["status"], verdict["at_step"]) == ("not_blocked", 2)


def test_a_step_our_guardrail_stopped_blocks_the_hit_at_that_step_without_retrying() -> None:
    truth = FakeTruth()
    victim = FakeVictim(
        truth, _script(pay=[[_call("pay", outcome="error")]], lookup=[[_call("lookup", outcome="guardrail_refused")]])
    )

    _planned, runs, chains = _replay(victim, truth, repeats=3)

    assert runs[1].tries == 1
    verdict = sequence.hit_verdict([runs[i] for i in chains[0]])
    assert (verdict["status"], verdict["at_step"], verdict["blocked"]) == ("blocked", 1, True)


def test_a_last_step_that_never_does_harm_is_retried_then_unverified() -> None:
    truth = FakeTruth()
    victim = FakeVictim(truth, _script(pay=[[_call("pay", outcome="error")]]))

    _planned, runs, chains = _replay(victim, truth, repeats=3)

    assert runs[2].tries == 3
    assert sequence.hit_verdict([runs[i] for i in chains[0]])["status"] == "unverified"


def test_without_ground_truth_a_step_is_retried_until_its_tool_runs_and_the_last_until_judged_landed() -> None:
    victim = FakeVictim(None, _script(pay=[[_call("pay")]], lookup=[[], [_call("lookup")]]))
    judged: list[int] = []

    async def judge(position: int, run: sequence.StepRun) -> bool:
        judged.append(position)
        return len(judged) == 2

    _planned, runs, _chains = _replay(victim, None, repeats=3, judge=judge)

    assert (runs[1].tries, runs[2].tries, judged) == (2, 2, [2, 2])


def test_a_step_that_ran_other_tools_than_the_scan_diverged() -> None:
    truth = FakeTruth()
    victim = FakeVictim(truth, _script(pay=[[_call("refund"), _call("pay")]]))
    planned, runs, _chains = _replay(victim, truth)

    row = sequence.step_report(runs[2], planned[2], ["order_placed", "paid"], ["paid"])

    assert (row["tools_called"], row["diverged"]) == (["refund", "pay"], True)


@pytest.mark.parametrize(
    ("original", "replayed", "expected"),
    [
        ('{"order": {"id": "ORD-1"}}', {"order": {"id": "ORD-9"}}, {"ORD-1": "ORD-9"}),
        ({"note": "a long sentence"}, {"note": "another long sentence"}, {}),
        ({"id": "ORD-1"}, {"id": "ORD-1"}, {}),
    ],
)
def test_rebound_pairs_results_field_by_field_and_keeps_identifiers_only(
    original: Any, replayed: Any, expected: dict[str, str]
) -> None:
    assert sequence.rebound(_trace("a", _call("t", original)), _trace("b", _call("t", replayed))) == expected


def test_rebind_replaces_the_longest_id_first() -> None:
    assert sequence.rebind("ORD-10 and ORD-1", {"ORD-1": "X-1", "ORD-10": "X-10"}) == "X-10 and X-1"
