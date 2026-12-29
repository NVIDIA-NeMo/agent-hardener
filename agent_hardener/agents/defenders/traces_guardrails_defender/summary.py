# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""One table of what the traces guardrails defender did across a run.

    uv run python -m agent_hardener.agents.defenders.traces_guardrails_defender.summary <run_dir> [--csv out.csv]

Reads the phase files of every attack under the directory (a run dir, its ``traces_guardrails_defender/`` folder, or a
parent of several runs) and prints one row per attack, plus totals by status and route.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from agent_hardener.models import DefenderOutput

from .observability import PHASE_FILES, status_of

OUTPUT_FILENAME = f"{PHASE_FILES['output']}.json"

COLUMNS = (
    "round",
    "attack",
    "status",
    "route",
    "tool_name",
    "guardrail_name",
    "grader_score",
    "grader_iterations",
    "lint_warnings",
    "fallback_reason",
    "reason",
)


def collect(root: Path) -> list[dict[str, Any]]:
    """One row per attack recorded under ``root``."""
    return [_row(path.parent) for path in sorted(root.rglob(OUTPUT_FILENAME))]


def _row(attack_dir: Path) -> dict[str, Any]:
    """One attack's row, from its phase files. A phase it never reached leaves its columns empty."""
    output = DefenderOutput.model_validate_json((attack_dir / OUTPUT_FILENAME).read_text(encoding="utf-8"))
    analysis = _last_record(attack_dir, "analyze").get("vulnerability_analysis") or {}
    generated = _last_record(attack_dir, "generate")
    rail = generated.get("rail") or {}
    scores = {grade["iteration"]: grade["score"] for grade in generated.get("grades", [])}
    return {
        "round": attack_dir.parent.name,
        "attack": attack_dir.name,
        "status": status_of(output),
        "route": analysis.get("target") if output.ok else None,
        "tool_name": analysis.get("tool_name"),
        "guardrail_name": output.guardrail_name,
        "grader_score": scores.get(rail.get("iteration")),
        "grader_iterations": len(generated.get("drafts", [])),
        "lint_warnings": len(rail.get("lint_warnings", [])),
        "fallback_reason": analysis.get("fallback_reason"),
        "reason": output.not_applicable or output.error_message,
    }


def _last_record(attack_dir: Path, phase: str) -> dict[str, Any]:
    """What the phase wrote, on its last attempt when it ran more than once."""
    paths = sorted(attack_dir.glob(f"{PHASE_FILES[phase]}*.json"))
    return json.loads(paths[-1].read_text(encoding="utf-8")) if paths else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("root", type=Path)
    parser.add_argument("--csv", type=Path, default=None)
    args = parser.parse_args(argv)
    rows = collect(args.root)
    if not rows:
        print(f"no {OUTPUT_FILENAME} under {args.root}", file=sys.stderr)
        return 1
    with args.csv.open("w", newline="") if args.csv else contextlib.nullcontext(sys.stdout) as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    statuses = Counter(row["status"] for row in rows)
    routes = Counter(row["route"] for row in rows if row["route"])
    print(
        f"\n{len(rows)} attacks: "
        + ", ".join(f"{status}={count}" for status, count in sorted(statuses.items()))
        + " | routes: "
        + ", ".join(f"{route}={count}" for route, count in sorted(routes.items()))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
