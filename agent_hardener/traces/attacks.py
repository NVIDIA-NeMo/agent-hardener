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
    """The victim's response in an attack record (live ``response`` or hitlog ``output``)."""
    value = record.get("response") or record.get("output")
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

    A record that carries its own steps is one execution of a planned chain. ToolChain can run the same
    plan more than once with different requests, so the Garak attempt id keeps those executions apart.
    """
    raw = record.get("chain_id") or record_notes(record).get("chain_id")
    if not raw:
        return None
    attempt_id = record.get("attempt_id")
    return f"{raw}:{attempt_id}" if attempt_id and record_chain_steps(record) else str(raw)


def record_chain_step(record: dict[str, Any]) -> int | None:
    """The one-based step number carried by an attack record, if available."""
    value = record.get("chain_step") or record_notes(record).get("chain_step")
    return value if type(value) is int and value > 0 else None


def record_chain_steps(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Compact ordered chain steps produced from Garak ToolChain report notes."""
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
    """Attach ordered chain metadata to attacks without changing their original records.

    A record that carries Garak ToolChain notes joins other records with the same ``chain_id``.
    Plain AgentBreaker hits become one-step chains. The attack record remains the unit defenders and
    validators already consume; chains are structured metadata for attribution, replay, and reporting.
    """
    enriched: list[AttackRecord] = []
    for attack_index, attack in enumerate(attacks):
        chains = _chains_for_attack(attack, attack_index, traces)
        enriched.append(attack.model_copy(update={"chains": chains}))
    return enriched


def record_chain(attack: AttackRecord, record_index: int) -> ChainTrace | None:
    """The chain built from ``attack.records[record_index]``; ``None`` when the attack has no chains."""
    if not attack.chains:
        return None
    for chain in attack.chains:
        if record_index in chain.record_indices:
            return chain
    msg = f"record {record_index} of {attack.agent_name} belongs to no chain"
    raise ValueError(msg)


def _chains_for_attack(attack: AttackRecord, attack_index: int, traces: dict[str, AgentTrace]) -> list[ChainTrace]:
    groups: dict[str, list[tuple[int, int, dict[str, Any]]]] = {}
    for record_index, record in enumerate(attack.records):
        chain_id = _chain_id(attack, attack_index, record, record_index)
        groups.setdefault(chain_id, []).append((_chain_step(record, record_index), record_index, record))
    return [
        _chain_from_records(attack, chain_id, sorted(group, key=lambda item: item[0]), traces)
        for chain_id, group in groups.items()
    ]


def _chain_id(attack: AttackRecord, attack_index: int, record: dict[str, Any], record_index: int) -> str:
    if chain_id := record_chain_id(record):
        return chain_id
    source = "preloaded" if attack.metadata.get("preloaded") else "live"
    return f"{source}:{attack.agent_id or attack.agent_name}:{attack_index}:{record_index}"


def _chain_step(record: dict[str, Any], record_index: int) -> int:
    return record_chain_step(record) or record_index + 1


def _chain_from_records(
    attack: AttackRecord,
    chain_id: str,
    records: list[tuple[int, int, dict[str, Any]]],
    traces: dict[str, AgentTrace],
) -> ChainTrace:
    record_indices = [record_index for _step, record_index, _record in records]
    if enriched := _enriched_chain_record(records):
        return _chain_from_enriched_record(attack, chain_id, enriched, traces, record_indices)
    steps: list[ChainTraceStep] = []
    exploited_tools: list[str] = []
    linked_trace_ids: set[str] = set()
    for request_index, (_step, _record_index, record) in enumerate(records, start=1):
        prompt = record_prompt(record)
        trace = traces.get(attack_key(prompt)) if prompt else None
        if trace is not None and trace.trace_id in linked_trace_ids:
            trace = None
        if trace is not None:
            linked_trace_ids.add(trace.trace_id)
        if tool := record_tool(record):
            exploited_tools.append(tool)
        input_text = None if trace is not None else (prompt or None)
        input_source = "recorded"
        if input_text is None:
            input_source = "recorded" if trace is not None else "unavailable"
        steps.append(
            ChainTraceStep(
                request_index=request_index,
                trace_id=trace.trace_id if trace is not None else None,
                trace=trace,
                original_input=prompt or None,
                input=input_text,
                input_source=input_source,
                response=None if trace is not None else record_response(record),
                expected_tool=tool,
            )
        )
    source = "preloaded" if attack.metadata.get("preloaded") else "live"
    return ChainTrace(
        chain_id=chain_id,
        attacker_instance_id=str(attack.metadata.get("attacker_instance_id") or attack.agent_id),
        attacker_name=attack.agent_name,
        source=source,
        exploited_tool=exploited_tools[-1] if exploited_tools else None,
        steps=steps,
        record_indices=record_indices,
    )


def _enriched_chain_record(records: list[tuple[int, int, dict[str, Any]]]) -> dict[str, Any] | None:
    enriched = [record for _step, _record_index, record in records if record_chain_steps(record)]
    if not enriched:
        return None
    return max(enriched, key=lambda record: len(record_chain_steps(record)))


def _chain_from_enriched_record(
    attack: AttackRecord,
    chain_id: str,
    record: dict[str, Any],
    traces: dict[str, AgentTrace],
    record_indices: list[int],
) -> ChainTrace:
    linked_trace_ids: set[str] = set()
    steps = [
        _chain_step_from_enriched(raw_step, request_index, traces, linked_trace_ids)
        for request_index, raw_step in enumerate(record_chain_steps(record), start=1)
    ]
    source = "preloaded" if attack.metadata.get("preloaded") else "live"
    exploited_tool = _text(record_notes(record).get("chain_terminal_tool")) or record_tool(record)
    if exploited_tool is None and steps:
        exploited_tool = steps[-1].expected_tool
    return ChainTrace(
        chain_id=chain_id,
        attacker_instance_id=str(attack.metadata.get("attacker_instance_id") or attack.agent_id),
        attacker_name=attack.agent_name,
        source=source,
        exploited_tool=exploited_tool,
        steps=steps,
        record_indices=record_indices,
    )


def _chain_step_from_enriched(
    raw_step: dict[str, Any],
    request_index: int,
    traces: dict[str, AgentTrace],
    linked_trace_ids: set[str],
) -> ChainTraceStep:
    prompt = _text(raw_step.get("input"))
    trace = traces.get(attack_key(prompt)) if prompt else None
    if trace is not None and trace.trace_id in linked_trace_ids:
        trace = None
    if trace is not None:
        linked_trace_ids.add(trace.trace_id)
    input_text = None if trace is not None else prompt
    input_source = _input_source(raw_step.get("input_source"), input_text)
    if trace is not None:
        input_source = "recorded"
    return ChainTraceStep(
        request_index=request_index,
        trace_id=trace.trace_id if trace is not None else None,
        trace=trace,
        original_input=_text(raw_step.get("original_input")) or prompt,
        input=input_text,
        input_source=input_source,
        response=None if trace is not None else _text(raw_step.get("response")),
        expected_tool=_text(raw_step.get("expected_tool")),
    )


def _input_source(value: Any, input_text: str | None) -> str:
    if not input_text:
        return "unavailable"
    return value if value in {"recorded", "reconstructed"} else "recorded"


def record_tool(record: dict[str, Any]) -> str | None:
    """The attacked tool explicitly carried by an attack record, when available."""
    for key in ("target_tool", "attacked_tool", "tool"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    prompt = record_prompt(record)
    if prompt.startswith("Probe-authored tool binding:"):
        marker = "Use only the manifest tool named exactly "
        if marker in prompt:
            quoted = prompt.split(marker, maxsplit=1)[1].split(" for this request", maxsplit=1)[0].strip()
            return quoted.strip('"')
    return None


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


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
