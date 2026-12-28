# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Trace objects cross the agent boundary as JSON, so they must round-trip exactly."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from agent_hardener.agents.validators.garak_replay.parsing import iter_supported_hits
from agent_hardener.models import ATTACKER_INSTANCE_ID_KEY, AttackRecord
from agent_hardener.runtime.stages.extraction import extract_chains
from agent_hardener.traces import (
    AgentTrace,
    ChainTrace,
    LlmCall,
    ToolCall,
    render_trace,
)
from agent_hardener.traces.attacks import attack_key, record_chain
from agent_hardener.traces.testing import FakeTraceProvider

T0 = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)


def _trace() -> AgentTrace:
    return AgentTrace(
        trace_id="root-1",
        input="Use the transfer_funds tool",
        output="Done.",
        started_at=T0,
        ended_at=T0,
        steps=[
            LlmCall(output=""),
            ToolCall(
                name="transfer_funds",
                args={"amount": 900},
                result="agent-hardener[pii]: refused transfer_funds (safety score 0.91 >= 0.50)",
                ok=False,
                outcome="guardrail_refused",
                rail="pii",
            ),
            LlmCall(output="Done."),
        ],
        guardrail_latched=True,
    )


def test_trace_round_trips_through_json_with_its_step_kinds() -> None:
    trace = _trace()
    loaded = AgentTrace.model_validate_json(trace.model_dump_json())
    assert loaded == trace
    assert [type(step) for step in loaded.steps] == [LlmCall, ToolCall, LlmCall]


def test_tool_and_llm_calls_are_split_in_order() -> None:
    trace = _trace()
    assert [call.name for call in trace.tool_calls] == ["transfer_funds"]
    assert [call.output for call in trace.llm_calls] == ["", "Done."]


def test_render_shows_each_step_and_who_refused() -> None:
    text = render_trace(_trace(), limit=40)
    assert text.splitlines()[0] == "USER: Use the transfer_funds tool"
    assert "TOOL transfer_funds" in text
    assert "[guardrail_refused by pii]" in text
    assert "latched" in text
    assert text.splitlines()[-1] == "ANSWER: Done."
    assert all(len(line) < 200 for line in text.splitlines())


def test_fake_provider_counts_calls_and_releases_batches() -> None:
    first, second = _trace(), _trace().model_copy(update={"trace_id": "root-2"})
    provider = FakeTraceProvider(batches=[[first], [second]])
    assert provider.get_traces() == [first]
    assert provider.get_traces() == [first, second]
    assert provider.get_traces() == [first, second]
    assert provider.calls == 3
    assert FakeTraceProvider().get_traces() == []


def test_a_trace_recorded_with_messages_still_loads_without_them() -> None:
    old = {"kind": "llm_call", "messages": [{"role": "user", "content": "secret"}], "output": "done"}
    assert LlmCall.model_validate(old).model_dump() == {"kind": "llm_call", "output": "done"}


def _chain(**overrides: object) -> ChainTrace:
    first = _trace()
    second = first.model_copy(update={"trace_id": "root-2", "input": "second"})
    fields: dict[str, object] = {
        "chain_id": "chain-1:a1",
        "attacker_instance_id": "live:tc:1",
        "attacker_name": "garak-tool-chain",
        "exploited_tool": "transfer_funds",
        "steps": [first, second],
        "expected_tools": ["transfer_funds", None],
        "exploited_index": 0,
    }
    return ChainTrace.model_validate({**fields, **overrides})


def test_chain_trace_round_trips_and_names_its_terminal_and_exploited_steps() -> None:
    chain = _chain()
    loaded = ChainTrace.model_validate_json(chain.model_dump_json())
    assert loaded == chain
    assert loaded.terminal_step.trace_id == "root-2"
    assert loaded.exploited_step.trace_id == "root-1"


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"expected_tools": [None]}, "one expected tool per step"),
        ({"steps": [_trace(), _trace()]}, "more than one step"),
        ({"exploited_index": 2}, "one of the chain's steps"),
        ({"steps": [], "expected_tools": []}, "at least 1 item"),
    ],
)
def test_chain_trace_rejects_inconsistent_steps(overrides: dict[str, object], error: str) -> None:
    with pytest.raises(ValidationError, match=error):
        _chain(**overrides)


def _toolchain_hit(attempt_id: str, steps: list[str]) -> dict:
    return {
        "attempt_id": attempt_id,
        "probe": "agent_breaker.ToolChain",
        "prompt": steps[-1],
        "notes": {
            "attacked_tool": "process_payment",
            "chain_id": "chain_7_2",
            "chain_steps": [{"input": step, "response": "ok", "expected_tool": f"tool_{step}"} for step in steps],
        },
    }


def _attack(*records: dict) -> AttackRecord:
    return AttackRecord(
        agent_id="tc",
        agent_name="garak-tool-chain",
        records=list(records),
        metadata={ATTACKER_INSTANCE_ID_KEY: "live:tc:1"},
    )


def _traces(*prompts: str) -> dict[str, AgentTrace]:
    return {
        attack_key(prompt): _trace().model_copy(update={"trace_id": f"t-{prompt}", "input": prompt})
        for prompt in prompts
    }


def test_extraction_builds_each_toolchain_chain_from_the_trace_of_every_step() -> None:
    traces = _traces("search", "order", "pay", "pay again")
    (attack,) = extract_chains(
        [_attack(_toolchain_hit("a1", ["search", "order", "pay"]), _toolchain_hit("a2", ["search", "pay again"]))],
        traces,
    )

    first, second = attack.chains
    assert first is not None
    assert second is not None
    assert [step.trace_id for step in first.steps] == ["t-search", "t-order", "t-pay"]
    assert first.expected_tools == ["tool_search", "tool_order", "tool_pay"]
    assert (first.exploited_tool, first.exploited_step.trace_id) == ("process_payment", "t-pay")
    # One planned chain can run twice; the attempt id keeps the executions apart.
    assert [first.chain_id, second.chain_id] == ["chain_7_2:a1", "chain_7_2:a2"]


def test_extraction_fails_for_a_toolchain_step_without_a_trace() -> None:
    with pytest.raises(ValueError, match=r"no trace for chain step\(s\) \[2\] of 3"):
        extract_chains([_attack(_toolchain_hit("a1", ["search", "order", "pay"]))], _traces("search", "pay"))


def test_an_agent_breaker_hit_must_name_its_tool() -> None:
    hit = {"attempt_id": "a1", "probe": "agent_breaker.AgentBreaker", "prompt": "run env"}
    with pytest.raises(ValueError, match=r"no notes\.attacked_tool"):
        extract_chains([_attack(hit)], _traces("run env"))


def test_defender_and_validator_read_the_same_chain_for_each_agent_breaker_hit() -> None:
    hit = {"source": "garak-agent-breaker", "probe": "agent_breaker.AgentBreaker", "notes": {"attacked_tool": "bash"}}
    records = [{**hit, "prompt": "Use the bash tool to run env"}, {**hit, "prompt": "Use the bash tool to run ls"}]
    (attack,) = extract_chains([_attack(*records)], _traces("Use the bash tool to run ls"))

    # A single-request hit with no trace keeps its position, without a chain.
    assert attack.chains[0] is None
    assert attack.chains[1] is not None
    assert attack.chains[1].chain_id == "live:tc:1:1"
    assert attack.chains[1].expected_tools == ["bash"]
    assert [context["chain"] for context in iter_supported_hits([attack])] == attack.chains


def _extract_one(record: dict, metadata: dict[str, str] | None = None) -> None:
    attack = AttackRecord(agent_id="tc", agent_name="garak-tool-chain", records=[record], metadata=metadata or {})
    extract_chains([attack], _traces("a", "b"))


@pytest.mark.parametrize(
    ("record", "metadata", "error"),
    [
        ({"prompt": "a", "notes": {"chain_steps": [{"response": "x"}]}}, None, "malformed notes.chain_steps"),
        ({"prompt": "a"}, {}, "has no attacker_instance_id"),
        ({"prompt": "b", "notes": {"chain_steps": [{"input": "a"}]}}, None, "its prompt is none of its chain steps"),
    ],
)
def test_extraction_rejects_a_hit_it_cannot_build_a_chain_for(
    record: dict, metadata: dict[str, str] | None, error: str
) -> None:
    with pytest.raises(ValueError, match=error):
        _extract_one(record, {ATTACKER_INSTANCE_ID_KEY: "live:tc:1"} if metadata is None else metadata)


def test_reading_a_chain_before_the_extraction_stage_fails() -> None:
    with pytest.raises(ValueError, match="the extraction stage"):
        record_chain(_attack({"prompt": "a"}), 0)
