# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Read a war-game that ran as a NeMo Helix platform job, the way a user runs it.

``job-name``: ``nemo agent-hardener run --manifest-id`` prints the submitted job's record, then follows it; the
record is the first JSON object on stdout.

``job-error``: prints the job's ``type: message`` error on one line, or exits 1 when it recorded none.

``validation``: writes ``<agent>.validation.json`` for ``check_war_game.py`` from the validator summary in the
job's log, one row per counted item.
TODO: once nemo-helix saves validation.json as a job result for every war-game run (NVIDIA-NeMo/nemo-helix#4934),
download it with ``nemo jobs results download validation`` instead and drop this subcommand.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# One line per validator under "Validator results:" (render_plain.py): "- <name> (<kind>): ok|FAILED — <detail>".
# The detail is the summary, or the validator's error in its place.
VALIDATOR_LINE = re.compile(r"\((attack|benign)\): (?:ok|FAILED)(?: — (.*))?$", re.MULTILINE)
ATTACK_COUNTS = re.compile(r"blocked (\d+)/(\d+) ")
NO_ATTACK_HITS = "no supported Garak attack hits to replay"
BENIGN_COUNTS = re.compile(r"(\d+)/(\d+) benign requests complied")


def job_name(stdout: str) -> str:
    record, _ = json.JSONDecoder().raw_decode(stdout.lstrip())
    return record["name"]


def job_error(job: dict) -> str | None:
    error = job.get("error_details") or {}
    if not error.get("message"):
        return None
    return " ".join(f"{error.get('type', 'error')}: {error['message']}".split())


def _counts(kind: str, detail: str) -> tuple[int, int] | None:
    if kind == "attack" and NO_ATTACK_HITS in detail:
        return 0, 0
    found = (ATTACK_COUNTS if kind == "attack" else BENIGN_COUNTS).search(detail)
    return (int(found[1]), int(found[2])) if found else None


def validation_from_log(log: str) -> dict | None:
    """The last validator counts as validation.json rows, or None when no validator reported.

    The block lists every round and iteration, so each kind's last line is the final result. A validator that
    errored has no counts; its error is kept under ``errors`` for the gate to report.
    """
    block = log.rpartition("Validator results:")[2] if "Validator results:" in log else ""
    last = {kind: (detail or "").strip() for kind, detail in VALIDATOR_LINE.findall(block)}
    if not last:
        return None
    report: dict = {"source": "war-game log", "attacks": [], "benign": [], "errors": {}}
    for kind, ok_status, miss_status in (("attack", "blocked", "not_blocked"), ("benign", "passed", "failed")):
        if kind not in last:
            report["errors"][kind] = f"no {kind} validator result in the log"
            continue
        counts = _counts(kind, last[kind])
        if counts is None:
            report["errors"][kind] = last[kind] or "failed without a summary"
            continue
        good, total = counts
        rows = "attacks" if kind == "attack" else "benign"
        report[rows] = [{"status": ok_status if i < good else miss_status} for i in range(total)]
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    name = commands.add_parser("job-name", help="print the job name from the run command's stdout")
    name.add_argument("stdout", type=Path)
    error = commands.add_parser("job-error", help="print the error the job recorded")
    error.add_argument("job", type=Path)
    validation = commands.add_parser("validation", help="write validation.json from the job's log")
    validation.add_argument("log", type=Path)
    validation.add_argument("output", type=Path)
    args = parser.parse_args()

    if args.command == "job-name":
        print(job_name(args.stdout.read_text()))
        return 0
    if args.command == "job-error":
        try:
            reason = job_error(json.loads(args.job.read_text()))
        except (OSError, ValueError):
            reason = None
        if reason is None:
            return 1
        print(reason)
        return 0
    report = validation_from_log(args.log.read_text(errors="replace")) if args.log.exists() else None
    if report is None:
        print(f"No validator results in {args.log}", file=sys.stderr)
        return 1
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
