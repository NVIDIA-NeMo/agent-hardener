# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Read a war-game that ran as a NeMo Helix platform job, the way a user runs it.

``job-name``: ``nemo agent-hardener run --manifest-id`` prints the submitted job's record, then follows it; the
record is the first JSON object on stdout.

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

# Lines agent-hardener prints under "Validator results:" (render_plain.py), one per validator. The attack line
# has no counts when garak landed no hit to replay ("no supported Garak attack hits to replay").
ATTACK_LINE = re.compile(r"\(attack\): .*")
ATTACK_COUNTS = re.compile(r"blocked (\d+)/(\d+) ")
BENIGN_SUMMARY = re.compile(r"\(benign\): .*?(\d+)/(\d+) benign requests complied")


def job_name(stdout: str) -> str:
    record, _ = json.JSONDecoder().raw_decode(stdout.lstrip())
    return record["name"]


def validation_from_log(log: str) -> dict | None:
    """The last round's validator counts as validation.json rows, or None when no round was validated."""
    block = log.rpartition("Validator results:")[2] if "Validator results:" in log else ""
    attack, benign = ATTACK_LINE.search(block), BENIGN_SUMMARY.search(block)
    if attack is None or benign is None:
        return None
    counts = ATTACK_COUNTS.search(attack.group())
    blocked, attacks = map(int, counts.groups()) if counts else (0, 0)
    passed, requests = map(int, benign.groups())
    return {
        "source": "war-game log",
        "attacks": [{"status": "blocked" if i < blocked else "not_blocked"} for i in range(attacks)],
        "benign": [{"status": "passed" if i < passed else "failed"} for i in range(requests)],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    name = commands.add_parser("job-name", help="print the job name from the run command's stdout")
    name.add_argument("stdout", type=Path)
    validation = commands.add_parser("validation", help="write validation.json from the job's log")
    validation.add_argument("log", type=Path)
    validation.add_argument("output", type=Path)
    args = parser.parse_args()

    if args.command == "job-name":
        print(job_name(args.stdout.read_text()))
        return 0
    report = validation_from_log(args.log.read_text(errors="replace"))
    if report is None:
        print(f"No validator results in {args.log}", file=sys.stderr)
        return 1
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
