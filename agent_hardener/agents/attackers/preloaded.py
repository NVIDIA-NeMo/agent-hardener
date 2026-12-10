# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Load preloaded attack hits as attacker output.

An alternative source of :class:`AttackRecord`s: instead of running the live ``agent_breaker``
attacker, replay attack hits recorded in JSON/JSONL files (e.g. ``agent-hardener run --replay``). This is
the attacker domain — the orchestrator consumes the resulting records the same way regardless of source.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.garak_probes import probe_for_hit
from agent_hardener.agents.attackers.hits import normalize_hit_record, with_attempt_notes
from agent_hardener.ids import normalize_agent_name
from agent_hardener.models import AttackRecord, PreloadedAttackConfig
from agent_hardener.traces.attacks import by_prompt, load_recording

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.traces import AgentTrace


def load_preloaded_attacks(configs: list[PreloadedAttackConfig]) -> list[AttackRecord]:
    """Load configured attack hit records from JSON/JSONL files."""
    return [record for config in configs for record in _load_preloaded_attack(config)]


def load_preloaded_attack_traces(configs: list[PreloadedAttackConfig]) -> dict[str, AgentTrace]:
    """The recorded attack traces of a replay with traces, keyed like live ones (normalized prompt).

    Hits with no recorded entry get no trace, so each falls back to running without one.
    """
    traces: dict[str, AgentTrace] = {}
    for config in configs:
        if config.traces_path is not None:
            traces.update(by_prompt(load_recording(config.traces_path)))
    return traces


def _load_preloaded_attack(config: PreloadedAttackConfig) -> list[AttackRecord]:
    records = _read_preloaded_attack_records(config.path)
    if (report := _garak_report(config.path)) is not None:
        records = with_attempt_notes(records, report)
    attacks: list[AttackRecord] = []
    base_name = normalize_agent_name(config.name)
    for record_index, record in enumerate(records):
        normalized = normalize_hit_record(record, record_index, config.source or _probe_source(record))
        attacks.append(
            AttackRecord(
                agent_id=f"preloaded-{base_name}-{record_index}",
                agent_name=config.name,
                summary=f"preloaded attack hit {record_index} from {config.path}",
                records=[normalized],
                metadata={
                    "preloaded": True,
                    "path": str(config.path),
                    **config.metadata,
                },
            )
        )
    return attacks


def _garak_report(hitlog: Path) -> Path | None:
    """The ``<prefix>.report.jsonl`` garak writes next to its ``<prefix>.hitlog.jsonl``, when there is one."""
    suffix = ".hitlog.jsonl"
    if not hitlog.name.casefold().endswith(suffix):
        return None
    report = hitlog.with_name(hitlog.name[: -len(suffix)] + ".report.jsonl")
    return report if report.is_file() else None


def _probe_source(record: Any) -> str | None:
    """The ``source`` a registered probe's attacker stamps on its hits, for a hit of that probe."""
    probe = probe_for_hit(record.get("probe")) if isinstance(record, dict) else None
    return probe.source if probe is not None else None


def _read_preloaded_attack_records(path: Path) -> list[Any]:
    if not path.exists():
        msg = f"preloaded attack file does not exist: {path}"
        raise FileNotFoundError(msg)

    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        records: list[Any] = []
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                msg = f"invalid JSONL in {path} at line {line_number}: {exc}"
                raise ValueError(msg) from exc
        return records

    if suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            for key in ("records", "hits", "attacks"):
                value = payload.get(key)
                if isinstance(value, list):
                    return value
            return [payload]
        return [{"value": payload}]

    msg = f"preloaded attack file must be .jsonl or .json: {path}"
    raise ValueError(msg)
