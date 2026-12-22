# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Attack traces: which trace belongs to which attack hit, and the recording a replay loads back.

The recording (``round_<N>/attack_traces.json``) is a list of self-contained entries
``{prompt, response, trace}``. It is written with the same models the rest of the pipeline uses, so a
replay loads it with no backend involved, and a file exported by any backend in this format works.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import TypeAdapter

from agent_hardener.models.base import AgentHardenerModel
from agent_hardener.models.contracts import ATTACKER_INSTANCE_ID_KEY
from agent_hardener.models.traces import AgentTrace, ChainTrace, ChainTraceStep
from agent_hardener.traces.matching import find_attack_trace, normalize

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from agent_hardener.models import AttackRecord

ATTACK_TRACES_FILENAME = "attack_traces.json"


class RecordedAttackTrace(AgentHardenerModel):
    """One attack hit and the trace of the attempt that produced it."""

    prompt: str
    response: str
    trace: AgentTrace


_RECORDING = TypeAdapter(list[RecordedAttackTrace])


def attack_key(prompt: str) -> str:
    """The key attack traces are stored and looked up under: the normalized prompt."""
    return normalize(prompt)


def record_prompt(record: dict[str, Any]) -> str:
    """The prompt of an attack record: a plain string, or the first text turn of a garak hitlog prompt."""
    prompt = record.get("prompt")
    if isinstance(prompt, str):
        return prompt
    if isinstance(prompt, dict):
        for turn in prompt.get("turns") or []:
            content = turn.get("content") if isinstance(turn, dict) else None
            text = content.get("text") if isinstance(content, dict) else None
            if isinstance(text, str) and text:
                return text
    return ""


def record_response(record: dict[str, Any]) -> str:
    """The victim's response in an attack record (live ``response``, hitlog ``output``, report ``outputs``)."""
    value = record.get("response") or record.get("output")
    if value is None and isinstance(record.get("outputs"), list):
        value = next((output for output in record["outputs"] if output), None)
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return value["text"]
    return ""


def record_notes(record: dict[str, Any]) -> dict[str, Any]:
    """Structured metadata attached to a hitlog row by the attacker adapter."""
    return record["notes"] if isinstance(record.get("notes"), dict) else {}


def record_chain_id(record: dict[str, Any]) -> str | None:
    """The chain identifier carried by an attack record, if the attacker supplied one.

    ToolChain can run the same planned chain more than once with different requests, so the Garak attempt
    id keeps those executions apart.
    """
    raw = record_notes(record).get("chain_id")
    if not raw:
        return None
    attempt_id = record.get("attempt_id")
    return f"{raw}:{attempt_id}" if attempt_id else str(raw)


def record_chain_steps(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Ordered chain steps the ToolChain adapter wrote into the record's notes."""
    steps = record_notes(record).get("chain_steps")
    return [step for step in steps if isinstance(step, dict)] if isinstance(steps, list) else []


def collect_attack_traces(attacks: Iterable[AttackRecord], traces: list[AgentTrace]) -> list[RecordedAttackTrace]:
    """Match every attack hit to its trace, keeping only the hits that have one.

    ``traces`` should already be windowed to the attack stage. Each trace is claimed once, so a prompt
    the attacker sent twice is matched to two different attempts.
    """
    claimed: set[str] = set()
    found: list[RecordedAttackTrace] = []
    for attack in attacks:
        for record in attack.records:
            prompt = record_prompt(record)
            if not prompt:
                continue
            response = record_response(record)
            trace = find_attack_trace(traces, prompt, response, claimed=claimed)
            if trace is not None:
                found.append(RecordedAttackTrace(prompt=prompt, response=response, trace=trace))
    return found


def with_chain_traces(attacks: Iterable[AttackRecord], traces: dict[str, AgentTrace]) -> list[AttackRecord]:
    """Attach one chain per attack record without changing the records.

    A record with ToolChain notes carries its own ordered steps; any other hit becomes a one-step chain. The
    attack record remains the unit defenders and validators consume; chains are structured metadata for
    attribution, replay, and reporting.
    """
    return [
        attack.model_copy(
            update={
                "chains": [
                    _record_chain(attack, attack_index, record_index, record, traces)
                    for record_index, record in enumerate(attack.records)
                ]
            }
        )
        for attack_index, attack in enumerate(attacks)
    ]


def record_chain(attack: AttackRecord, record_index: int) -> ChainTrace | None:
    """The chain built from ``attack.records[record_index]``; ``None`` when the attack has no chains."""
    if not attack.chains:
        return None
    if len(attack.chains) != len(attack.records):
        msg = f"{attack.agent_name} has {len(attack.chains)} chains for {len(attack.records)} records"
        raise ValueError(msg)
    return attack.chains[record_index]


def _record_chain(
    attack: AttackRecord, attack_index: int, record_index: int, record: dict[str, Any], traces: dict[str, AgentTrace]
) -> ChainTrace:
    linked: set[str] = set()
    if raw_steps := record_chain_steps(record):
        steps = [
            _chain_step(index, step["input"], step.get("response"), step.get("expected_tool"), traces, linked)
            for index, step in enumerate(raw_steps, start=1)
        ]
        exploited_tool = record_notes(record).get("chain_terminal_tool") or steps[-1].expected_tool
    else:
        prompt = record_prompt(record) or None
        steps = [_chain_step(1, prompt, record_response(record) or None, None, traces, linked)]
        exploited_tool = None
    source = "preloaded" if attack.metadata.get("preloaded") else "live"
    return ChainTrace(
        chain_id=record_chain_id(record)
        or f"{source}:{attack.agent_id or attack.agent_name}:{attack_index}:{record_index}",
        attacker_instance_id=str(attack.metadata.get(ATTACKER_INSTANCE_ID_KEY) or attack.agent_id),
        attacker_name=attack.agent_name,
        exploited_tool=exploited_tool,
        steps=steps,
    )


def _chain_step(
    request_index: int,
    prompt: str | None,
    response: str | None,
    expected_tool: str | None,
    traces: dict[str, AgentTrace],
    linked: set[str],
) -> ChainTraceStep:
    trace = traces.get(attack_key(prompt)) if prompt else None
    # One trace observed one request: a prompt repeated within the chain replays from its own input.
    if trace is not None and trace.trace_id in linked:
        trace = None
    if trace is not None:
        linked.add(trace.trace_id)
    return ChainTraceStep(
        request_index=request_index,
        trace_id=trace.trace_id if trace is not None else None,
        trace=trace,
        input=None if trace is not None else prompt,
        response=None if trace is not None else response,
        expected_tool=expected_tool,
    )


def by_prompt(recorded: Iterable[RecordedAttackTrace]) -> dict[str, AgentTrace]:
    """Index recorded traces by :func:`attack_key`; a repeated prompt keeps its first attempt."""
    indexed: dict[str, AgentTrace] = {}
    for entry in recorded:
        indexed.setdefault(attack_key(entry.prompt), entry.trace)
    return indexed


def dump_recording(recorded: list[RecordedAttackTrace]) -> list[dict[str, Any]]:
    """The recording as JSON-ready data."""
    return _RECORDING.dump_python(recorded, mode="json")


def load_recording(path: Path) -> list[RecordedAttackTrace]:
    """Load a recording. Raises ``ValueError`` (pydantic's ``ValidationError``) on an invalid file."""
    return _RECORDING.validate_json(path.read_bytes())
