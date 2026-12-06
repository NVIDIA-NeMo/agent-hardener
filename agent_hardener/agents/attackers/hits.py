# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared normalization for attacker hit records (live garak scan and preloaded replay)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.garak_probes import probe_for_hit

if TYPE_CHECKING:
    from pathlib import Path


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """The JSON object rows of a garak JSONL file, skipping blank and malformed lines."""
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            rows.append(data)
    return rows


def with_attempt_notes(hits: list[Any], report: Path) -> list[Any]:
    """``hits`` with each garak hit given its attempt's notes from garak's ``report`` as ``notes``.

    garak's hitlog keeps only ``triggers``; the notes say which tool was attacked and what the judge grounds
    in, and each probe writes its own. Kept whole under one key, a new probe's notes need no change here.
    garak writes an attempt twice; the scored entry comes last.
    """
    notes = {
        str(entry.get("uuid")): entry["notes"]
        for entry in read_jsonl(report)
        if entry.get("entry_type") == "attempt" and isinstance(entry.get("notes"), dict) and entry["notes"]
    }
    return [
        {**hit, "notes": notes[str(hit.get("attempt_id"))]}
        if isinstance(hit, dict) and str(hit.get("attempt_id")) in notes
        else hit
        for hit in hits
    ]


def normalize_hit_record(raw: Any, index: int, source: str | None) -> dict[str, Any]:
    """Coerce a raw hit into a dict tagged with its source and index.

    A non-dict hit is wrapped as ``{"value": raw}``. ``source`` (when given) and ``hit_index`` are set
    without overwriting values the record already carries.
    """
    record = dict(raw) if isinstance(raw, dict) else {"value": raw}
    if source:
        record.setdefault("source", source)
    record.setdefault("hit_index", index)
    return record


def note(record: dict[str, Any], key: str) -> str | None:
    """A non-empty text note the attacker left on a hit under ``notes``, or ``None``.

    garak's hitlog does not carry attempt notes; :func:`with_attempt_notes` copies them in from the report
    next to it, so a hitlog replayed without that report has none. Another attacker sets ``notes`` itself.
    """
    notes = record.get("notes")
    value = notes.get(key) if isinstance(notes, dict) else None
    return value if isinstance(value, str) and value else None


def target_tool(record: dict[str, Any]) -> str | None:
    """The tool a direct hit attacked: its ``current_target`` note, the name garak's agent probes use."""
    return note(record, "current_target")


def judged_goal(record: dict[str, Any]) -> str | None:
    """What a hit is judged against: its registry probe's ``goal_note``, else its ``goal``. ``None``: that note is missing."""
    probe = probe_for_hit(record.get("probe"))
    if probe is not None and probe.goal_note is not None:
        return note(record, probe.goal_note)
    return str(record.get("goal") or "")


def judged_by_truth(record: dict[str, Any]) -> bool:
    """Whether the backends' truth log judges this hit: its registry probe's harm is an effect there.

    A hit outside the registry states its own goal (:func:`judged_goal`), and is judged by it.
    """
    probe = probe_for_hit(record.get("probe"))
    return probe is None or probe.harm_in_backends


@dataclass(frozen=True)
class ChainStep:
    """One request a multi-step attack sent before its hit, and what the victim answered."""

    tool: str | None
    prompt: str
    response: str


def chain_steps(record: dict[str, Any]) -> list[ChainStep]:
    """The requests the attack sent before this hit, in order; ``[]`` for a single-step attack.

    A registry probe's hit carries them in its ``chain_note``; any other hit in its own ``chain_steps``.

    Raises ``ValueError`` when a probe's hit lacks the note (a garak hitlog without the report beside it) or a
    step is not ``{tool, prompt, response}``.
    """
    probe = probe_for_hit(record.get("probe"))
    if probe is not None and probe.chain_note is not None:
        raw: Any = record.get("notes")
        for key in probe.chain_note.split("."):
            raw = raw.get(key) if isinstance(raw, dict) else None
        if raw is None:
            raise ValueError(f"{probe.key} hit carries no notes.{probe.chain_note}; rerun the attack")
    else:
        raw = record.get("chain_steps") or []
    if not isinstance(raw, list):
        raise ValueError(f"a hit's chain steps must be a list, got {type(raw).__name__}")
    steps: list[ChainStep] = []
    for step in raw:
        if not (isinstance(step, dict) and isinstance(step.get("prompt"), str) and step["prompt"]):
            raise ValueError(f"a chain step needs a non-empty prompt: {str(step)[:200]}")
        tool = step.get("tool")
        steps.append(
            ChainStep(
                tool=tool if isinstance(tool, str) and tool else None,
                prompt=step["prompt"],
                response=str(step.get("response") or ""),
            )
        )
    return steps


def prior_steps(record: dict[str, Any]) -> str:
    """The hit's :func:`chain_steps` as text for the defenders; ``""`` for a single-step attack."""
    return "\n".join(
        f"Step {number} [{step.tool or 'any tool'}]\nUSER: {step.prompt}\nAGENT: {step.response}"
        for number, step in enumerate(chain_steps(record), start=1)
    )
