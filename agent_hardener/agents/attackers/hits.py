# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared normalization for attacker hit records (live garak scan and preloaded replay)."""

from __future__ import annotations

import json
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


def prior_steps(record: dict[str, Any]) -> str:
    """What the attack did before this hit: its registry probe's ``evidence_note``, else its ``prior_steps``.

    ``""`` when it has neither, as for a single-step attack.
    """
    probe = probe_for_hit(record.get("probe"))
    if probe is not None and probe.evidence_note is not None:
        return note(record, probe.evidence_note) or ""
    return str(record.get("prior_steps") or "")
