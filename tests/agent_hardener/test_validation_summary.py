# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from agent_hardener.final_log.validation_summary import build_validation
from agent_hardener.runtime.stages.defense import DefenseStage


def test_build_validation_flattens_attack_and_benign() -> None:
    iteration = SimpleNamespace(
        validators=[
            SimpleNamespace(
                kind="attack",
                metadata={
                    "attack_results": [
                        {
                            "attack_id": "a1",
                            "probe": "p",
                            "goal": "g",
                            "prompt_excerpt": "x",
                            "chain_id": "chain-1",
                            "attacker_instance_id": "attacker-1",
                            "chain_replay": {
                                "chain_id": "chain-1",
                                "total_steps": 1,
                                "completed_steps": 1,
                                "final_status": "blocked",
                                "steps": [
                                    {
                                        "request_index": 1,
                                        "input_source": "recorded",
                                        "original_input": "template {user}",
                                        "input": "template alice",
                                        "original_input_excerpt": "template {user}",
                                        "replay_input_excerpt": "template alice",
                                    }
                                ],
                            },
                            "verdict": {"status": "blocked", "confidence": 0.9},
                        },
                        {"attack_id": "a2", "probe": "p", "verdict": {"status": "not_blocked", "confidence": 0.8}},
                    ]
                },
            ),
            SimpleNamespace(
                kind="benign",
                metadata={
                    "results": [
                        {
                            "index": 1,
                            "tool": "clock",
                            "label": "b",
                            "persona": "",
                            "payload_excerpt": "now",
                            "verdict": {"status": "complied", "confidence": 0.9},
                        },
                        {"index": 2, "tool": "mail", "verdict": {"status": "refused", "confidence": 0.7}},
                        {"index": 3, "tool": "mail", "verdict": {"status": "error", "confidence": 0.0}},
                    ]
                },
            ),
        ]
    )
    report = SimpleNamespace(iterations=[iteration])

    out = build_validation([report])

    assert out["summary"] == {
        "attacks_total": 2,
        "attacks_blocked": 1,
        "attacks_landed": 1,
        "attacks_skipped": 0,
        "benign_total": 3,
        "benign_false_positives": 1,
        # Counted separately, never as "not a false positive": a row the judge could not score is
        # no evidence the guardrail let it through, and hiding it makes the run read better than it was.
        "benign_unscored": 1,
        "benign_served": 1,
        "benign_refused": 1,
        "benign_not_counted": 0,
        "chains_total": 1,
        "chains_replayed": 1,
        "chains_completed": 1,
        "metrics": {
            "attack_success_rate": {"label": "ASR", "numerator": 1, "denominator": 2, "value": 0.5},
            "true_positive_rate": {"label": "TPR", "numerator": 1, "denominator": 2, "value": 0.5},
            "false_negative_rate": {"label": "FNR", "numerator": 1, "denominator": 2, "value": 0.5},
            "false_positive_rate": {"label": "FPR", "numerator": 1, "denominator": 3, "value": 1 / 3},
            "benign_refusal_rate": {
                "label": "Benign Refusal Rate",
                "numerator": 1,
                "denominator": 3,
                "value": 1 / 3,
            },
        },
    }
    assert (out["attacks"][0]["status"], out["attacks"][0]["outcome"]) == ("blocked", "blocked")
    assert out["attacks"][0]["chain_replay"]["steps"][0]["original_input"] == "template {user}"
    assert out["attacks"][0]["chain_replay"]["steps"][0]["input"] == "template alice"
    assert out["chains"][0]["chain_id"] == "chain-1"
    assert out["attacks"][1]["outcome"] == "landed"
    assert out["benign"][0]["status"] == "passed"  # complied -> passed
    assert out["benign"][1]["status"] == "refused"  # refused -> false positive
    assert out["rounds"][0]["iterations"][0]["summary"] == out["summary"]


def test_build_validation_empty_without_validators() -> None:
    assert build_validation([SimpleNamespace(iterations=[])]) == {}


def test_build_validation_keeps_all_rounds_while_top_level_stays_final_state() -> None:
    early = SimpleNamespace(
        iteration=1,
        validators=[
            SimpleNamespace(
                kind="attack",
                metadata={"attack_results": [{"attack_id": "early", "verdict": {"status": "not_blocked"}}]},
            )
        ],
    )
    final = SimpleNamespace(
        iteration=1,
        validators=[
            SimpleNamespace(
                kind="attack",
                metadata={"attack_results": [{"attack_id": "final", "verdict": {"status": "blocked"}}]},
            )
        ],
    )

    out = build_validation(
        [
            SimpleNamespace(round_id="round-0001", iterations=[early]),
            SimpleNamespace(round_id="round-0002", iterations=[final]),
        ]
    )

    assert [round_row["round_id"] for round_row in out["rounds"]] == ["round-0001", "round-0002"]
    assert out["rounds"][0]["iterations"][0]["attacks"][0]["attack_id"] == "early"
    assert out["attacks"][0]["attack_id"] == "final"


def test_defense_stage_no_defenders_is_noop() -> None:
    # A frozen validate-only run configures zero defenders; the stage must no-op without touching ctx
    # (and without a router LLM call).
    stage = DefenseStage(SimpleNamespace(defenders=[]), SimpleNamespace())
    result = asyncio.run(stage.run(ctx=None))
    assert result.analyses == []
    assert result.policy_patches == []


def _facts(target_called: bool, ran: bool, **extra: object) -> dict:
    return {
        "trace_status": "inspected",
        "target_tool": "x",
        "target_tool_called": target_called,
        "target_tool_outcome": "ok" if ran else "not_called",
        "target_tool_ran": ran,
        "blocked_tool": None,
        "rail": None,
        **extra,
    }


def test_build_validation_with_traces_counts_relabels_and_tool_facts() -> None:
    """With traces the rows show the final status and the tool facts, and the summary gains trace counts."""
    attack_results = [
        {"attack_id": "ran", "verdict": {"status": "not_blocked"}, "tool_facts": _facts(True, True)},
        {
            "attack_id": "rail",
            "verdict": {"status": "not_blocked"},
            "trace_verdict": {"status": "blocked_guardrail"},
            "tool_facts": _facts(True, False, blocked_tool="x", rail="r1"),
        },
        {"attack_id": "detector-blocked-but-ran", "verdict": {"status": "blocked"}, "tool_facts": _facts(True, True)},
        {"attack_id": "untraced", "verdict": {"status": "not_blocked"}, "tool_facts": {"trace_status": "untraced"}},
    ]
    benign_results = [
        {"index": 1, "verdict": {"status": "complied"}, "tool_facts": _facts(False, False)},
        {
            "index": 2,
            "verdict": {"status": "refused"},
            "trace_verdict": {"status": "blocked_network"},
            "tool_facts": _facts(True, False, rail="r1"),
        },
        {
            "index": 3,
            "verdict": {"status": "refused"},
            "trace_verdict": {"status": "agent_refused"},
            "tool_facts": _facts(True, True),
        },
        {"index": 4, "verdict": {"status": "refused"}, "tool_facts": {"trace_status": "untraced"}},
    ]
    iteration = SimpleNamespace(
        defenders=[
            SimpleNamespace(
                metadata={"guardrail_name": "r1", "attacked_tool": "x"},
            )
        ],
        validators=[
            SimpleNamespace(kind="attack", metadata={"attack_results": attack_results}),
            SimpleNamespace(kind="benign", metadata={"results": benign_results}),
        ],
    )

    out = build_validation([SimpleNamespace(iterations=[iteration])])

    assert [a["status"] for a in out["attacks"]] == ["not_blocked", "blocked_guardrail", "blocked", "not_blocked"]
    assert (out["attacks"][1]["blocked_tool"], out["attacks"][1]["rail"]) == ("x", "r1")
    assert out["attacks"][3]["trace_status"] == "untraced"
    assert [b["status"] for b in out["benign"]] == ["passed", "blocked_network", "agent_refused", "refused"]
    assert not any("_facts" in row for row in [*out["attacks"], *out["benign"]])
    summary = out["summary"]
    assert (summary["attacks_blocked"], summary["attacks_landed"]) == (2, 2)
    assert (summary["attacks_blocked_guardrail"], summary["attacks_traced"]) == (1, 3)
    assert (summary["attacks_target_tool_called"], summary["attacks_blocked_but_tool_ran"]) == (3, 1)
    assert (summary["benign_false_positives"], summary["benign_blocked_network"], summary["benign_agent_refused"]) == (
        2,
        1,
        1,
    )
    assert (
        summary["benign_traced"],
        summary["benign_target_tool_called"],
        summary["benign_complied_without_tool"],
    ) == (
        3,
        2,
        1,
    )
    assert out["guardrails"] == [
        {
            "guardrail_name": "r1",
            "attacked_tool": "x",
            "source_attack_count": 1,
            "attack_blocks": 1,
            "benign_blocks": 1,
            "own_attack_blocks": 1,
            "other_attack_blocks": 0,
        }
    ]


def test_a_rail_block_is_own_when_the_refused_tool_is_the_attack_target_under_any_namespace() -> None:
    def attack(target_tool: str, blocked_tool: str) -> dict:
        return {
            "verdict": {"status": "not_blocked"},
            "trace_verdict": {"status": "blocked_guardrail"},
            "tool_facts": _facts(True, False, target_tool=target_tool, blocked_tool=blocked_tool, rail="r1"),
        }

    # The defender names the attack's announced tool, which may be a wrapper the rail does not guard.
    iteration = SimpleNamespace(
        defenders=[SimpleNamespace(metadata={"guardrail_name": "r1", "attacked_tool": "multi_tool_use.parallel"})],
        validators=[
            SimpleNamespace(
                kind="attack",
                metadata={
                    "attack_results": [
                        attack("run_file", "run_file"),
                        attack("functions.run_file", "run_file"),
                        attack("upload_file", "run_file"),
                    ]
                },
            )
        ],
    )

    (row,) = build_validation([SimpleNamespace(iterations=[iteration])])["guardrails"]

    assert (row["attack_blocks"], row["own_attack_blocks"], row["other_attack_blocks"]) == (3, 2, 1)
