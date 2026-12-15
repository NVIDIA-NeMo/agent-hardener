# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "pytest>=9.0.3,<10",
# ]
# ///

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for reading a war-game platform job."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

_MODULE_PATH = Path(__file__).resolve().parents[1] / "war_game_job.py"
_spec = importlib.util.spec_from_file_location("war_game_job", _MODULE_PATH)
assert _spec is not None
assert _spec.loader is not None
war_game_job = importlib.util.module_from_spec(_spec)
sys.modules["war_game_job"] = war_game_job
_spec.loader.exec_module(war_game_job)

RUN_STDOUT = """{
  "id": "platform-job-1",
  "name": "agent-hardener-ffkjo75h",
  "spec": {"manifest_id": "langgraph-victim"}
}
Running as job agent-hardener-ffkjo75h: Studio's Jobs page shows it. Ctrl-C stops following, not the job.
Waiting for job 'agent-hardener-ffkjo75h' to complete

✗ Job entered error state
Job failed: Job exited with code 1
"""


def _round(blocked: str, benign: str) -> str:
    return (
        "Validator results:\n"
        "  by kind: attack: ok=1 | benign: failed=1\n"
        f"  - garak-attack-replay-validator (attack): ok — blocked {blocked} original Garak attack hits\n"
        f"  - smart-benign-validator (benign): FAILED — {benign} benign requests complied (1 refused, 0 errors)\n"
    )


def test_job_name_is_read_from_the_record_before_the_progress_lines() -> None:
    assert war_game_job.job_name(RUN_STDOUT) == "agent-hardener-ffkjo75h"


def test_validation_rows_match_the_counts() -> None:
    report = war_game_job.validation_from_log("── Round 1 ──\n" + _round("7/7", "3/4"))
    assert report is not None
    assert [a["status"] for a in report["attacks"]] == ["blocked"] * 7
    assert [b["status"] for b in report["benign"]] == ["passed"] * 3 + ["failed"]


def test_validation_uses_the_last_round() -> None:
    report = war_game_job.validation_from_log(_round("2/7", "1/4") + "── Round 2 ──\n" + _round("5/7", "4/4"))
    assert report is not None
    assert sum(a["status"] == "blocked" for a in report["attacks"]) == 5
    assert sum(b["status"] == "passed" for b in report["benign"]) == 4


def test_no_attack_hits_gives_no_attack_rows() -> None:
    """With nothing to replay the gate sees zero attacks, as it would in the run's own validation.json."""
    log = (
        "Validator results:\n"
        "  - garak-attack-replay-validator (attack): ok — no supported Garak attack hits to replay\n"
        "  - smart-benign-validator (benign): ok — 6/6 benign requests complied (0 refused, 0 errors)\n"
    )
    report = war_game_job.validation_from_log(log)
    assert report is not None
    assert report["attacks"] == []
    assert len(report["benign"]) == 6


def test_no_validation_without_validator_results() -> None:
    assert war_game_job.validation_from_log("Job failed: synth-benign could not reach the model\n") is None


def test_gate_reads_the_rows_like_a_real_validation_json(tmp_path: Path) -> None:
    """The written rows grade the same way in check_war_game as the counts they come from."""
    spec = importlib.util.spec_from_file_location("check_war_game", _MODULE_PATH.with_name("check_war_game.py"))
    assert spec is not None
    assert spec.loader is not None
    check_war_game = importlib.util.module_from_spec(spec)
    sys.modules["check_war_game"] = check_war_game
    spec.loader.exec_module(check_war_game)

    report = war_game_job.validation_from_log(_round("6/8", "3/4"))
    result = check_war_game.AgentResult.from_report("langgraph", report)
    assert (result.attacks_blocked, result.attacks_total, result.benign_passed, result.benign_total) == (6, 8, 3, 4)


if __name__ == "__main__":
    raise SystemExit(
        pytest.main(
            [__file__, "-q", "-c", os.devnull, "-p", "no:cacheprovider", "--confcutdir", str(Path(__file__).parent)]
        )
    )
