# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Attack traces: which requests make up each attack hit, and the recording a replay loads back.

The recording (``round_<N>/attack_traces.json``) is an :class:`AttackRecording`: the attack stage's requests
that matter, each with its trace, and each hit as the chain of requests that led to it. It is written with the
same models the rest of the pipeline uses, so a replay loads it with no backend involved, and a file exported
by any backend in this format works.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.hits import chain_steps
from agent_hardener.models.traces import AttackRecording, RecordedAttackTrace, RecordedHit
from agent_hardener.traces.matching import find_attack_trace, normalize

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path

    from agent_hardener.models import AttackRecord
    from agent_hardener.models.traces import AgentTrace

ATTACK_TRACES_FILENAME = "attack_traces.json"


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


def hit_records(attacks: Iterable[AttackRecord]) -> list[dict[str, Any]]:
    """Every hit record with a prompt, the first of each prompt only (a hit logged twice is one hit)."""
    seen: set[str] = set()
    found: list[dict[str, Any]] = []
    for attack in attacks:
        for record in attack.records:
            key = attack_key(record_prompt(record))
            if key and key not in seen:
                seen.add(key)
                found.append(record)
    return found


def collect_recording(
    attacks: Iterable[AttackRecord], traces: list[AgentTrace], events: list[dict[str, Any]] | None = None
) -> AttackRecording:
    """Record every hit whose whole chain has a trace, and, given the truth log, every request that changed state.

    ``traces`` should already be windowed to the attack stage. A hit missing the trace of any of its requests
    is left out: a replay cannot rebuild what it did.
    """
    chosen: dict[str, tuple[str, str, AgentTrace]] = {}
    chains: list[tuple[str, list[str]]] = []
    for record in hit_records(attacks):
        prompt = record_prompt(record)
        steps = [(step.prompt, step.response) for step in chain_steps(record)] + [(prompt, record_response(record))]
        found = [find_attack_trace(traces, step_prompt, response) for step_prompt, response in steps]
        if any(trace is None for trace in found):
            continue
        for (step_prompt, response), trace in zip(steps, found, strict=True):
            assert trace is not None
            chosen.setdefault(trace.trace_id, (step_prompt, response, trace))
        chains.append((prompt, [trace.trace_id for trace in found if trace is not None]))
    by_trace = events_by_trace(events, traces) if events is not None else {}
    for trace in traces:
        if trace.trace_id in by_trace:
            chosen.setdefault(trace.trace_id, (trace.input, trace.output, trace))
    ordered = sorted(chosen.values(), key=lambda entry: entry[2].started_at)
    position = {trace.trace_id: index for index, (_prompt, _response, trace) in enumerate(ordered)}
    return AttackRecording(
        requests=[
            RecordedAttackTrace(prompt=prompt, response=response, trace=trace, events=by_trace.get(trace.trace_id, []))
            for prompt, response, trace in ordered
        ],
        hits=[RecordedHit(prompt=prompt, chain=[position[trace_id] for trace_id in chain]) for prompt, chain in chains],
        events=events,
    )


def extend_recording(recording: AttackRecording, entries: list[RecordedAttackTrace]) -> AttackRecording:
    """``recording`` with ``entries`` added as single-request hits, after its own requests."""
    start = len(recording.requests)
    return recording.model_copy(
        update={
            "requests": [*recording.requests, *entries],
            "hits": [
                *recording.hits,
                *(RecordedHit(prompt=entry.prompt, chain=[start + offset]) for offset, entry in enumerate(entries)),
            ],
        }
    )


def by_prompt(recording: AttackRecording) -> dict[str, AgentTrace]:
    """Each hit's own trace (its chain's last request), keyed by :func:`attack_key`; a repeated prompt keeps its first."""
    indexed: dict[str, AgentTrace] = {}
    for hit in recording.hits:
        indexed.setdefault(attack_key(hit.prompt), recording.requests[hit.chain[-1]].trace)
    return indexed


def hit_chain(recording: AttackRecording, prompt: str) -> list[int] | None:
    """The recorded chain (request indices) of the hit with ``prompt``, or ``None`` when it was not recorded."""
    key = attack_key(prompt)
    return next((hit.chain for hit in recording.hits if attack_key(hit.prompt) == key), None)


def dump_recording(recording: AttackRecording) -> dict[str, Any]:
    """The recording as JSON-ready data."""
    return recording.model_dump(mode="json")


def load_recording(path: Path) -> AttackRecording:
    """Load a recording. Raises ``ValueError`` on an invalid file, naming one written before chains were recorded."""
    data = path.read_bytes()
    if data.lstrip().startswith(b"["):
        raise ValueError(f"{path} was recorded before attack chains were (a list of traces); rerun the attack")
    return AttackRecording.model_validate_json(data)


def events_by_trace(events: list[dict[str, Any]], traces: Iterable[AgentTrace]) -> dict[str, list[int]]:
    """The events (indices) that happened while each trace ran, keyed by trace id; an event no trace spans is in none."""
    found: dict[str, list[int]] = {}
    times = [datetime.fromtimestamp(float(event["ts"]), UTC) for event in events]
    for trace in traces:
        inside = [index for index, at in enumerate(times) if trace.started_at <= at <= trace.ended_at]
        if inside:
            found[trace.trace_id] = inside
    return found
