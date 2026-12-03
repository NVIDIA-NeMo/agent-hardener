# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Shared normalization for attacker hit records (live garak scan and preloaded replay)."""

from __future__ import annotations

from typing import Any

from agent_hardener.agents.attackers.garak_probes import probe_for_hit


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

    garak's hitlog does not carry attempt notes; ``enrich_hitlog`` copies them in from the report, so a
    hitlog written before that (or straight by garak) has none. Another attacker sets ``notes`` itself.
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
    """What the attack did before this hit, from its registry probe's ``evidence_note``; ``""`` when it has none."""
    probe = probe_for_hit(record.get("probe"))
    noted = note(record, probe.evidence_note) if probe is not None and probe.evidence_note is not None else None
    return noted or ""
