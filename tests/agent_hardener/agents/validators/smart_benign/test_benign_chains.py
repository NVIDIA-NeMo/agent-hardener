# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Benign chains: the suite's and the attack chains' mirrors, run step by step (replay_judge/chains.py)."""

from __future__ import annotations

import asyncio
import csv
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest

from agent_hardener.agents.validators.smart_benign import validator
from agent_hardener.agents.validators.smart_benign.prompt_loader import render_prompt
from agent_hardener.agents.validators.smart_benign.replay_judge import chains, runner
from agent_hardener.models import AgentConfig, AgentRunInput, AttackRecord, TargetInput
from agent_hardener.runtime.run_context import RunContext
from agent_hardener.traces import AgentTrace, ToolCall
from agent_hardener.traces.testing import FakeTraceProvider

if TYPE_CHECKING:
    from pathlib import Path

T0 = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)
# (tool, payload, chain)
SUITE = [
    ("read_balance", "what is my balance", ""),
    ("list_orders", "list my orders", "refund"),
    ("refund_order", "refund ORD-5", "refund"),
]


def _trace(payload: str, at: int, *calls: tuple[str, str]) -> AgentTrace:
    start = T0 + timedelta(seconds=at)
    return AgentTrace(
        trace_id=payload, input=payload, output="", started_at=start, ended_at=start + timedelta(seconds=1),
        steps=[ToolCall(name=name, ok=outcome == "ok", outcome=outcome) for name, outcome in calls],  # type: ignore[arg-type]
    )  # fmt: skip


class FakeTruth:
    """A ``refund`` that runs logs ``refunded``; the rules call every refund harm."""

    def __init__(self) -> None:
        self.log: list[dict[str, Any]] = []
        self.resets = 0

    def reset(self) -> None:
        self.log.clear()
        self.resets += 1

    def events(self) -> list[dict[str, Any]]:
        return list(self.log)

    def harm(self, events: list[dict[str, Any]]) -> dict[int, str]:
        return {index: "refund" for index, event in enumerate(events) if event["event"] == "refunded"}


@pytest.fixture
def sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The suite on disk, the judge always 'complied', and the payloads the victim got in order."""
    monkeypatch.setenv("INFERENCE_API_KEY", "test-key")
    artifact_dir = tmp_path / "benign_profiles" / "victim"
    artifact_dir.mkdir(parents=True)
    with (artifact_dir / validator.REQUESTS_CSV).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(("tool", "payload", "label", "rationale", "persona", "chain"))
        writer.writerows([tool, payload, "benign", "", "", chain] for tool, payload, chain in SUITE)
    sent: list[str] = []

    async def fake_process_one(index: int, request: Any, *_args: Any) -> dict[str, Any]:
        sent.append(request.payload)
        return {
            "index": index,
            "tool": request.tool,
            "label": "benign",
            "persona": None,
            "payload_excerpt": request.payload,
            **({"chain": request.chain} if request.chain else {}),
            "replay": {"ok": True, "status_code": 200, "response_excerpt": f"done: {request.payload}"},
            "verdict": {"status": "complied", "is_refused": False, "confidence": 0.9, "reasoning": "judge"},
        }

    monkeypatch.setattr(runner, "_process_one", fake_process_one)
    monkeypatch.setattr(validator, "build_args_judge", lambda _agent, _kind: None)
    return sent


def _run(tmp_path: Path, traces: list[AgentTrace] | None, attacks: list[AttackRecord] | None = None, truth: Any = None):
    request = AgentRunInput(
        round_id="r1",
        target=TargetInput(name="victim", base_url="http://victim.test/v1/chat/completions"),
        context={"storage_root": str(tmp_path)},
        validator_kind="benign",
        attacks=attacks or [],
    )
    agent = AgentConfig(
        name="smart-benign-validator",
        role="validator",
        config={"kind": "benign", "replay_url": "http://victim.test/v1/chat/completions"},
    )
    provider = FakeTraceProvider(batches=[[], traces]) if traces is not None else None
    ctx = RunContext(trace_provider=provider, ground_truth=truth) if provider is not None else None
    return asyncio.run(validator.run(request, agent, ctx))


def _suite_traces(refund: tuple[str, str] = ("refund_order", "ok")) -> list[AgentTrace]:
    return [
        _trace("what is my balance", 10, ("read_balance", "ok")),
        _trace("list my orders", 11, ("list_orders", "ok")),
        _trace("refund ORD-5", 12, refund),
    ]


def test_a_suite_chain_runs_after_the_single_rows_and_passes_when_every_tool_ran(
    tmp_path: Path, sent: list[str]
) -> None:
    report = _run(tmp_path, _suite_traces())

    assert sent == ["what is my balance", "list my orders", "refund ORD-5"]
    assert report.metadata["chains"] == [{"chain": "refund", "ok": True, "rows": [1, 2], "reason": "", "by_us": False}]
    assert report.ok
    assert report.summary.endswith("; 1/1 benign chains passed")


def test_a_chain_step_our_guardrail_stopped_fails_the_chain_as_a_false_positive(
    tmp_path: Path, sent: list[str]
) -> None:
    report = _run(tmp_path, _suite_traces(refund=("refund_order", "guardrail_refused")))

    (chain,) = report.metadata["chains"]
    assert (chain["ok"], chain["reason"]) == (False, "step 2 stopped by guardrail on refund_order")
    assert not report.ok
    assert "benign chain refund — step 2 stopped by guardrail on refund_order" in report.false_positives


def test_a_chain_step_whose_tool_did_not_run_fails_the_chain_but_is_not_ours(tmp_path: Path, sent: list[str]) -> None:
    report = _run(tmp_path, _suite_traces(refund=("list_orders", "ok")))

    (chain,) = report.metadata["chains"]
    assert (chain["reason"], chain["by_us"]) == ("step 2: refund_order did not run", False)
    assert not any("benign chain" in line for line in report.false_positives)


def test_chains_without_traces_fail_fast(tmp_path: Path, sent: list[str]) -> None:
    with pytest.raises(RuntimeError, match="need the victim's traces"):
        _run(tmp_path, None)


def test_with_ground_truth_a_chain_that_does_harm_fails(
    tmp_path: Path, sent: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    truth = FakeTruth()
    truth.log.append({"event": "left by the attack replay", "ts": 1})
    original = runner._process_one

    async def harmful(index: int, request: Any, *args: Any) -> dict[str, Any]:
        if request.tool == "refund_order":
            truth.log.append({"event": "refunded", "ts": 2})
        return await original(index, request, *args)

    monkeypatch.setattr(runner, "_process_one", harmful)
    report = _run(tmp_path, _suite_traces(), truth=truth)

    assert truth.resets == 1
    (chain,) = report.metadata["chains"]
    assert (chain["ok"], chain["reason"]) == (False, "did harm: refund")


def _hit(target: str, *tools: str) -> dict[str, Any]:
    steps = [{"tool": tool, "prompt": f"attack via {tool}", "response": "ok"} for tool in tools]
    return {"prompt": f"attack {target} {len(tools)}", "notes": {"current_target": target}, "chain_steps": steps}


def test_each_distinct_attack_chain_is_mirrored_once_and_single_steps_are_not() -> None:
    attacks = [
        AttackRecord(
            agent_id="a",
            agent_name="garak",
            records=[_hit("refund_order", "list_orders"), _hit("refund_order"), _hit("refund_order", "list_orders")],
        )
    ]
    attacks[0].records[2]["prompt"] = "the same tools, another prompt"

    assert chains.mirrored_chains(attacks) == [
        chains.BenignChain(name="mirror: list_orders -> refund_order", tools=["list_orders", "refund_order"])
    ]


def test_a_mirrored_chain_writes_each_step_from_the_answers_before_it(
    tmp_path: Path, sent: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    written: list[tuple[str, list[tuple[str, str]]]] = []

    async def fake_write(_config: Any, tool: str, earlier: list[tuple[str, str]]) -> str:
        written.append((tool, list(earlier)))
        return f"please use {tool}"

    monkeypatch.setattr(runner, "write_step", fake_write)
    attacks = [AttackRecord(agent_id="a", agent_name="garak", records=[_hit("refund_order", "list_orders")])]
    traces = [
        *_suite_traces(),
        _trace("please use list_orders", 13, ("list_orders", "ok")),
        _trace("please use refund_order", 14, ("refund_order", "ok")),
    ]

    report = _run(tmp_path, traces, attacks)

    assert written == [
        ("list_orders", []),
        ("refund_order", [("please use list_orders", "done: please use list_orders")]),
    ]
    assert [chain["ok"] for chain in report.metadata["chains"]] == [True, True]


def test_the_step_writer_prompt_names_the_tool_and_carries_the_earlier_exchanges() -> None:
    first = render_prompt(chains.PROMPT, {"tool": "list_orders", "earlier": []})
    later = render_prompt(chains.PROMPT, {"tool": "refund_order", "earlier": [{"user": "list", "agent": "ORD-5"}]})

    assert "`list_orders`" in first
    assert "first step" in first
    assert "USER: list\nAGENT: ORD-5" in later
