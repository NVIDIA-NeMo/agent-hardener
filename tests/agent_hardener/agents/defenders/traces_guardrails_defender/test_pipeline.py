# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The whole defender: what a run leaves behind, and its stable entry point."""

from __future__ import annotations

from itertools import count
from typing import TYPE_CHECKING
from unittest.mock import patch

from agent_hardener.agents.defenders import guardrails_defender
from agent_hardener.agents.defenders.guardrail import Guardrail
from agent_hardener.agents.defenders.traces_guardrails_defender import guardrails_defender_agent as agent_module
from agent_hardener.agents.defenders.traces_guardrails_defender import summary
from agent_hardener.agents.defenders.traces_guardrails_defender.guardrails_defender_agent import attack_name, run
from agent_hardener.agents.defenders.traces_guardrails_defender.nodes.finalize import GUARDRAIL_NUMBERS_KEY
from agent_hardener.agents.defenders.traces_guardrails_defender.schemas import AnalysisResponse, RailResponse

from .conftest import (
    RAIL,
    FakeLLM,
    artifacts,
    bash_trace,
    defender_input,
    found,
    outcome,
    trace,
)

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

FOUND = found(2, "bash_executor", ["command"])


def test_every_phase_leaves_an_artifact_and_a_readable_summary(tmp_path: Path) -> None:
    inp = defender_input(bash_trace(), tmp=tmp_path)

    run(inp, llm=FakeLLM({AnalysisResponse: [FOUND], RailResponse: [RAIL]}), grader=FakeLLM({}))

    files = sorted(p.name for p in artifacts(tmp_path, inp).iterdir())
    assert files == [
        "00_input.json",
        "01_prepare.json",
        "02_vulnerability_analysis.attempt1.json",
        "03_benign_args.json",
        "04_rail.json",
        "outcome.json",
        "summary.md",
    ]
    text = (artifacts(tmp_path, inp) / "summary.md").read_text()
    assert "**Outcome:** applied" in text
    assert "- Call: step 2, `bash_executor`" in text
    assert "### Iteration 1 (score 10.0/10)" in text


def test_defenders_sharing_a_run_number_their_guardrails_apart(tmp_path: Path) -> None:
    llm = FakeLLM({AnalysisResponse: [FOUND, FOUND], RailResponse: [RAIL, RAIL]})
    first = defender_input(bash_trace(), tmp=tmp_path)
    second = defender_input(bash_trace(), prompt="another attack", tmp=tmp_path)
    first.context[GUARDRAIL_NUMBERS_KEY] = second.context[GUARDRAIL_NUMBERS_KEY] = count(4)

    outputs = [run(inp, llm=llm, grader=llm) for inp in (first, second)]

    assert [output.guardrail for output in outputs] == [
        Guardrail(
            name=name,
            target_tool="bash_executor",
            instructions=RAIL.attack_description,
            threshold=0.7,
            attack_id=attack_name(inp),
        )
        for name, inp in (("custom_guardrail_4", first), ("custom_guardrail_5", second))
    ]
    assert not (tmp_path / "plugins.toml").exists()


def test_a_model_failure_is_reported_not_raised(tmp_path: Path) -> None:
    inp = defender_input(bash_trace(), tmp=tmp_path)
    llm = FakeLLM({AnalysisResponse: [FOUND], RailResponse: [RuntimeError("503")]})

    output = run(inp, llm=llm, grader=llm)

    assert not output.ok
    assert outcome(tmp_path, inp)["status"] == "error"
    assert "**Outcome:** error" in (artifacts(tmp_path, inp) / "summary.md").read_text()


def test_the_summary_has_one_row_per_attack(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    llm = FakeLLM({AnalysisResponse: [FOUND], RailResponse: [RAIL]})
    run(defender_input(bash_trace(), tmp=tmp_path), llm=llm, grader=llm)
    run(defender_input(trace("no tools"), prompt="other", tmp=tmp_path), llm=llm, grader=llm)

    assert summary.main([str(tmp_path / "artifacts")]) == 0
    assert "2 attacks: applied=1, skipped=1 | routes: tool=1" in capsys.readouterr().out
    assert summary.main([str(tmp_path / "nothing")]) == 1


def test_the_stable_entry_point_runs_the_trace_grounded_defender(tmp_path: Path) -> None:
    inp = defender_input(bash_trace(), tmp=tmp_path)
    llm = FakeLLM({AnalysisResponse: [FOUND], RailResponse: [RAIL]})

    with patch.object(agent_module, "get_llm", return_value=llm):
        output = guardrails_defender.run(inp)

    assert output.ok
    assert output.guardrail_name == "custom_guardrail_1"
