# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Attack traces: which trace belongs to which attack hit, the chains built from them, and the recording.

Every request a hit sent is matched to its trace (:func:`collect_attack_traces`); a ToolChain hit sent
several, listed in its ``notes.chain_steps``. The extraction stage (:func:`extract_chains`) then builds
each hit's :class:`~agent_hardener.models.traces.ChainTrace` once, before defense.

The recording (``round_<N>/attack_traces.json``) is a list of self-contained entries
``{prompt, response, trace}``, one per request. It is written with the same models the rest of the
pipeline uses, so a replay loads it with no backend involved, and a file exported by any backend in this
format works.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import TypeAdapter

from agent_hardener.models.base import AgentHardenerModel
from agent_hardener.models.contracts import ATTACKER_INSTANCE_ID_KEY
from agent_hardener.models.traces import AgentTrace, ChainTrace
from agent_hardener.traces.matching import find_attack_trace, normalize

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

    from agent_hardener.models import AttackRecord

ATTACK_TRACES_FILENAME = "attack_traces.json"
#: Probes whose hits attack a named tool (AgentBreaker, ToolChain), as garak names them in a hit's ``probe``.
DIRECT_PROBE_PREFIX = "agent_breaker."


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


def record_attacked_tool(record: dict[str, Any]) -> str | None:
    """The tool a hit attacked, as ``enrich_hitlog`` copied it into ``notes.attacked_tool`` from garak's report.

    ``None`` for a hit that names no tool (an indirect injection). Raises ``ValueError`` for an AgentBreaker
    or ToolChain hit without one: its hitlog was not enriched by Agent Hardener.
    """
    tool = record_notes(record).get("attacked_tool")
    if isinstance(tool, str) and tool:
        return tool
    if str(record.get("probe") or "").startswith(DIRECT_PROBE_PREFIX):
        msg = (
            f"garak hit {record.get('attempt_id')!r} ({record.get('probe')}) has no notes.attacked_tool: its hitlog "
            "must be enriched by Agent Hardener (enrich_hitlog) from the garak report written beside it"
        )
        raise ValueError(msg)
    return None


def record_steps(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The requests a hit sent, in order, each ``{"input", "response", "expected_tool"}``.

    A ToolChain hit lists them in ``notes.chain_steps`` (written by ``enrich_hitlog``); any other hit sent
    one, its prompt, and has no steps when it has no prompt.
    """
    if _is_chain_record(record):
        steps = record_notes(record)["chain_steps"]
        if not isinstance(steps, list) or not all(isinstance(step, dict) and step.get("input") for step in steps):
            msg = f"garak hit {record.get('attempt_id')!r} has malformed notes.chain_steps"
            raise ValueError(msg)
        return steps
    prompt = record_prompt(record)
    return [{"input": prompt, "response": record_response(record)}] if prompt else []


def attacker_instance_id(attack: AttackRecord) -> str:
    """The id the attack stage stamped on ``attack``, unique in its round."""
    value = attack.metadata.get(ATTACKER_INSTANCE_ID_KEY)
    if not value:
        msg = f"attack {attack.agent_name!r} has no {ATTACKER_INSTANCE_ID_KEY}; the attack stage stamps it"
        raise ValueError(msg)
    return str(value)


def record_chain_id(attack: AttackRecord, record_index: int) -> str:
    """The id of ``attack.records[record_index]``, unique in its round.

    ``<garak chain_id>:<attempt_id>`` for a ToolChain hit, else ``<attacker_instance_id>:<attempt_id>``: ToolChain
    can run one planned chain more than once, so the attempt id keeps those executions apart. A hit without an
    attempt id is ``<attacker_instance_id>:<record_index>``.
    """
    record = attack.records[record_index]
    attempt_id = record.get("attempt_id")
    if not attempt_id:
        return f"{attacker_instance_id(attack)}:{record_index}"
    return f"{record_notes(record).get('chain_id') or attacker_instance_id(attack)}:{attempt_id}"


def collect_attack_traces(attacks: Iterable[AttackRecord], traces: list[AgentTrace]) -> list[RecordedAttackTrace]:
    """Match every request of every attack hit to its trace, keeping the requests that have one.

    ``traces`` should already be windowed to the attack stage. Each trace is claimed once, so a prompt
    the attacker sent twice is matched to two different attempts.
    """
    claimed: set[str] = set()
    found: list[RecordedAttackTrace] = []
    for attack in attacks:
        for record in attack.records:
            for step in record_steps(record):
                prompt, response = str(step["input"]), str(step.get("response") or "")
                trace = find_attack_trace(traces, prompt, response, claimed=claimed)
                if trace is not None:
                    found.append(RecordedAttackTrace(prompt=prompt, response=response, trace=trace))
    return found


def extract_chains(attacks: Iterable[AttackRecord], traces: Mapping[str, AgentTrace]) -> list[AttackRecord]:
    """The extraction stage: build each hit's chain once, after its traces are collected and before defense.

    Each step's trace is looked up by its input (:func:`attack_key`). The exploited step is the one whose
    input is the hit's prompt (the request garak scored), and the exploited tool is the hit's
    ``notes.attacked_tool``. Defense and validation only read the result (:func:`record_chain`).

    A single-request hit with no trace gets ``None`` and keeps the single-prompt path. Raises ``ValueError``
    for a ToolChain step with no trace — without every step's trace the chain can be neither defended nor
    replayed — and for an AgentBreaker or ToolChain hit whose notes name no tool.
    """
    return [
        attack.model_copy(
            update={
                "chains": [
                    _record_chain(attack, record_index, record, traces)
                    for record_index, record in enumerate(attack.records)
                ]
            }
        )
        for attack in attacks
    ]


def record_chain(attack: AttackRecord, record_index: int) -> ChainTrace | None:
    """The chain the extraction stage built for ``attack.records[record_index]``."""
    if len(attack.chains) != len(attack.records):
        msg = (
            f"attack {attack.agent_name!r} has {len(attack.chains)} chains for {len(attack.records)} records; "
            "the extraction stage (extract_chains) builds one per record"
        )
        raise ValueError(msg)
    return attack.chains[record_index]


def exploited_target(attack: AttackRecord, record_index: int) -> tuple[AgentTrace | None, str | None]:
    """The trace and tool ``attack.records[record_index]`` exploited, as the extraction stage chose them."""
    chain = record_chain(attack, record_index)
    if chain is not None:
        return chain.exploited_step, chain.exploited_tool
    return None, record_attacked_tool(attack.records[record_index])


def _is_chain_record(record: dict[str, Any]) -> bool:
    return "chain_steps" in record_notes(record)


def _record_chain(
    attack: AttackRecord, record_index: int, record: dict[str, Any], traces: Mapping[str, AgentTrace]
) -> ChainTrace | None:
    tool = record_attacked_tool(record)
    steps = record_steps(record)
    found = [traces.get(attack_key(str(step["input"]))) for step in steps]
    chain_id = record_chain_id(attack, record_index)
    if not _is_chain_record(record) and (not found or found[0] is None):
        return None
    missing = [index for index, trace in enumerate(found, start=1) if trace is None]
    if missing:
        msg = f"{attack.agent_name} hit {chain_id}: no trace for chain step(s) {missing} of {len(steps)}"
        raise ValueError(msg)
    prompt = attack_key(record_prompt(record))
    scored = [index for index, step in enumerate(steps) if attack_key(str(step["input"])) == prompt]
    if not scored:
        msg = f"{attack.agent_name} hit {chain_id}: its prompt is none of its chain steps"
        raise ValueError(msg)
    return ChainTrace(
        chain_id=chain_id,
        attacker_instance_id=attacker_instance_id(attack),
        attacker_name=attack.agent_name,
        exploited_tool=tool,
        steps=[trace for trace in found if trace is not None],
        expected_tools=[step.get("expected_tool") for step in steps] if _is_chain_record(record) else [tool],
        exploited_index=scored[-1],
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
