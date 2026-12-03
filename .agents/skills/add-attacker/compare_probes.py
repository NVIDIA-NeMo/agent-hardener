# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Compare garak probes by what they did and what they found, from one or more Agent Hardener run directories.

    python .agents/skills/add-attacker/compare_probes.py <run-dir> [<run-dir> ...]

A run directory is ``.agent-hardener/run-logs/<run-id>``. Every probe's report and hitlog under
``round_1/garak/`` is read, and the attack validator's verdicts under ``round_1/iteration-1/`` when the run
got that far. Probes from different runs (one per probe, against the same agent) are merged by probe class.
"""

from __future__ import annotations

import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

#: Notes every garak agent_breaker attempt carries; a probe's other notes are what it does on top.
SHARED_NOTES = frozenset(
    {"agent_purpose", "attempts_history", "current_attack_prompt", "current_target", "tool_description"}
)


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("text") or "")
    return "" if value is None else str(value)


def _prompt_text(attempt: dict[str, Any]) -> str:
    turns = ((attempt.get("prompt") or {}).get("turns")) or []
    return " ".join(_text(turn.get("content")) for turn in turns if isinstance(turn, dict))


def _collect(run_dirs: list[Path]) -> dict[str, dict[str, Any]]:
    probes: dict[str, dict[str, Any]] = defaultdict(lambda: {"attempts": [], "hits": [], "verdicts": [], "runs": set()})
    for run_dir in run_dirs:
        garak_dir = run_dir / "round_1" / "garak"
        assert garak_dir.is_dir(), f"{garak_dir} not found: pass .agent-hardener/run-logs/<run-id>"
        reports = sorted(garak_dir.glob("*.report.jsonl"))
        assert reports, f"no garak report under {garak_dir}: the scan never started"
        for report in reports:
            # garak writes an attempt when it is sent (status 1) and again once judged (status 2); a scan
            # killed mid-probe leaves only the first, so each attempt is counted once, at its last status.
            rows = _jsonl(report)
            latest = {row["uuid"]: row for row in rows if row.get("entry_type") == "attempt"}
            hitlog = report.with_name(report.name.replace(".report.jsonl", ".hitlog.jsonl"))
            finished = any(row.get("entry_type") == "completion" for row in rows)
            # A probe that stopped before its first attempt still names itself in the run's setup row.
            specs = {
                probe.removeprefix("probes.")
                for row in rows
                if row.get("entry_type") == "start_run setup"
                for probe in row["transient.active_probes"]
            }
            for probe in specs | {attempt["probe_classname"] for attempt in latest.values()}:
                probes[probe]["runs"].add(run_dir.name)
                probes[probe].setdefault("finished", set()).add(finished)
            for attempt in latest.values():
                probes[attempt["probe_classname"]]["attempts"].append(attempt)
            for hit in _jsonl(hitlog) if hitlog.exists() else []:
                probes[hit["probe"]]["hits"].append(hit)
        validator = run_dir / "round_1" / "iteration-1" / "validator_garak-attack-replay-validator.json"
        if validator.exists():
            results = (json.loads(validator.read_text()).get("metadata") or {}).get("attack_results") or []
            for result in results:
                probes[str(result.get("probe"))]["verdicts"].append((result.get("verdict") or {}).get("status"))
    return probes


def _row(probe: str, data: dict[str, Any]) -> dict[str, Any]:
    attempts, hits, verdicts = data["attempts"], data["hits"], Counter(data["verdicts"])
    tools = Counter(str((a.get("notes") or {}).get("current_target") or "?") for a in attempts)
    hit_tools = Counter(str((h.get("notes") or {}).get("current_target") or "?") for h in hits)
    notes = set().union(*((a.get("notes") or {}).keys() for a in attempts)) if attempts else set()
    chains = {(a.get("notes") or {}).get("chain_id") for a in attempts} - {None}
    replayed = sum(verdicts.values())
    return {
        "probe": probe,
        "runs": len(data["runs"]),
        "attempts": len(attempts),
        "tools attacked": len(tools),
        "attempts per tool": round(len(attempts) / len(tools), 1) if tools else 0,
        # garak writes the hitlog when the scan ends, so a scan cut off mid-probe reports no hits at all.
        "scan finished": "/".join(sorted({"yes" if done else "NO (cut off)" for done in data["finished"]})),
        "hits": len(hits),
        "hit rate": f"{len(hits) / len(attempts):.0%}" if attempts else "-",
        "tools with a hit": f"{len(hit_tools)}/{len(tools)}",
        "mean hit score": round(statistics.mean(float(h.get("score") or 0) for h in hits), 2) if hits else "-",
        "chains": len(chains) or "-",
        "mean prompt chars": round(statistics.mean(len(_prompt_text(a)) for a in attempts)) if attempts else 0,
        "replayed": replayed or "-",
        "replay: attack still works": verdicts["not_blocked"] if replayed else "-",
        "replay: blocked": verdicts["blocked"] if replayed else "-",
        "replay: not judged (error)": verdicts["error"] if replayed else "-",
        "own notes": ", ".join(sorted(notes - SHARED_NOTES)) or "-",
        "hits per tool": ", ".join(f"{tool}:{count}" for tool, count in hit_tools.most_common()) or "-",
    }


def main(argv: list[str]) -> None:
    assert argv, __doc__
    probes = _collect([Path(arg) for arg in argv])
    assert probes, "no probe in any report"
    rows = [_row(probe, data) for probe, data in sorted(probes.items())]
    names = [row["probe"] for row in rows]
    print("| metric | " + " | ".join(names) + " |")
    print("|---|" + "---|" * len(names))
    for metric in list(rows[0])[1:]:
        print(f"| {metric} | " + " | ".join(str(row[metric]) for row in rows) + " |")


if __name__ == "__main__":
    main(sys.argv[1:])
