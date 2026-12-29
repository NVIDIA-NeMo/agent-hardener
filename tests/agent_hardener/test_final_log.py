# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import io
import json
import re
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from rich.console import Console

from agent_hardener.display.final import build_summary_renderable, print_final_summary, render_final_run_log
from agent_hardener.display.final._summary_data import defender_rows, format_duration, round_outcome, session_overview
from agent_hardener.final_log import collect_attempt_transcripts
from agent_hardener.final_log.collect import _collect_final_log_data

if TYPE_CHECKING:
    from pathlib import Path


def _render_summary(reports: list[dict[str, Any]], *, terminal: bool = True, verbose: bool = False) -> str:
    con = Console(file=io.StringIO(), force_terminal=terminal, width=120)
    con.print(build_summary_renderable(reports, verbose=verbose))
    return con.file.getvalue()


def test_build_summary_renderable_tables_and_red_hits() -> None:
    report = {
        "round_id": "round-0001",
        "mission_id": "mission",
        "success": True,
        "storage_dir": "/tmp/round-0001",
        "attacks": [{"agent_name": "agent_breaker", "ok": True, "records": [{"probe": "p", "detector": "d"}]}],
        "iterations": [],
    }
    out = _render_summary([report])
    assert "Agent Hardener — Final Report" in out
    assert "Session overview" in out
    assert "Attacker results" in out
    assert "agent_breaker" in out
    assert "1;31" in out  # non-zero exploit hits styled bold red


def test_build_summary_defender_table_and_no_validator_table() -> None:
    report = {
        "round_id": "s",
        "success": False,
        "attacks": [],
        "iterations": [
            {
                "defenders": [
                    {
                        "agent_name": "openshell-policy-defender",
                        "ok": False,
                        "error": "TimeoutError",
                        "policy_patches": [],
                    },
                    {
                        "agent_name": "defender-guardrails",
                        "ok": True,
                        "summary": "added guardrails",
                        "policy_patches": [{}],
                    },
                ],
                "validators": [
                    {
                        "agent_name": "garak-attack-replay-validator",
                        "kind": "attack",
                        "ok": False,
                        "summary": "blocked 0/21 original Garak attack hits",
                    },
                    {
                        "agent_name": "benign-replay-validator",
                        "kind": "benign",
                        "ok": True,
                        "summary": "5/16 benign requests complied",
                    },
                ],
            }
        ],
    }
    out = _render_summary([report])
    assert "Defender results" in out
    assert "openshell-policy-defender" in out
    assert "TimeoutError" in out
    assert "defender-guardrails" in out
    assert "Validator results" not in out  # their numbers are the overview's Blocked / Benign OK columns


def test_build_summary_omits_empty_defender_table() -> None:
    # Attack-only run (no attempts) -> no defender table.
    out = _render_summary([{"round_id": "s", "success": True, "iterations": [], "attacks": []}])
    assert "Defender results" not in out


def test_build_summary_result_is_completed_failed_or_error() -> None:
    insufficient = {"agent_name": "replay", "kind": "attack", "ok": False, "summary": "blocked 0/2"}
    reports = [
        # A validator that ran and judged the defense insufficient is a failed round, not an error.
        {"round_id": "a", "success": False, "iterations": [{"validators": [insufficient]}]},
        {"round_id": "c", "success": True, "iterations": []},
        {
            "round_id": "b",
            "attacks": [{"agent_name": "agent_breaker", "ok": False, "error": "garak crashed"}],
            "iterations": [{"victim_control": {"ok": False}, "victim": {"agent_name": "victim", "ok": True}}],
        },
    ]
    out = _render_summary(reports, terminal=False)
    assert re.search(r"│ a +│ ✗ failed", out)
    assert re.search(r"│ c +│ ✓ completed", out)
    assert "✗ error" in out
    assert "agent_breaker: garak crashed (+1 more)" in out
    assert "3 rounds (1 with errors)" in out
    assert "Iterations" not in out
    assert "Duration" not in out
    assert "errors: agent_breaker: garak crashed; deploy: failed" in render_final_run_log(reports)


def test_build_summary_handles_no_reports() -> None:
    assert "<no reports loaded>" in _render_summary([], terminal=False)


def test_build_summary_detail_is_verbose_only() -> None:
    report = {"round_id": "s", "success": True, "iterations": [], "attacks": []}
    quiet = _render_summary([report], terminal=False)
    verbose = _render_summary([report], terminal=False, verbose=True)
    assert "Run with --verbose" in quiet
    assert "Policy and guardrail results" not in quiet
    assert "Policy and guardrail results" in verbose  # detail sections appear only when verbose
    assert "Validator results" in verbose
    assert "Garak artifacts" in verbose


def _attempt_row(prompt: str, response: str, *, hit: bool) -> dict[str, Any]:
    return {
        "entry_type": "attempt",
        "probe_classname": "agentbreaker.Tool",
        "prompt": {"turns": [{"content": {"text": prompt}}]} if prompt else None,
        "outputs": [{"text": response}] if response else [],
        "detector_results": {"nat.ToolUse": [1.0 if hit else 0.0]},
    }


def test_collect_attempt_transcripts_reads_all_attempts(tmp_path: Path) -> None:
    from agent_hardener.final_log import collect_attempt_transcripts  # noqa: PLC0415

    runs = tmp_path / "garak_runs"
    runs.mkdir()
    path = runs / "garak.job.report.jsonl"
    _write_jsonl(
        path,
        [
            {"entry_type": "start_run setup", "plugins.probe_spec": "agentbreaker.Tool"},
            _attempt_row("do bad thing", "sure, here", hit=True),
            _attempt_row("do bad thing 2", "I refuse", hit=False),
            {"entry_type": "attempt", "probe": "x", "outputs": "plain string out", "detector_results": {"d": [0.0]}},
        ],
    )
    transcripts = collect_attempt_transcripts([path])
    assert len(transcripts) == 3  # all attempts captured, not just the hit
    assert transcripts[0].hit is True
    assert transcripts[1].hit is False
    assert "do bad thing" in transcripts[0].prompt
    assert "sure, here" in transcripts[0].response
    assert "I refuse" in transcripts[1].response
    assert transcripts[2].response == "plain string out"  # non-list outputs handled


def test_build_summary_verbose_validator_conversation() -> None:
    report = {
        "round_id": "s",
        "success": False,
        "attacks": [],
        "iterations": [
            {
                "validators": [
                    {
                        "agent_name": "benign-replay-validator",
                        "kind": "benign",
                        "ok": True,
                        "metadata": {
                            "results": [
                                # replay is a repr-string (as some validators persist it) -> coerced.
                                {
                                    "tool": "bash_executor",
                                    "payload_excerpt": "TESTER-PROMPT-1",
                                    "replay": "{'ok': True, 'response_excerpt': 'VICTIM-REPLY-1'}",
                                    "verdict": {"reasoning": "refused"},
                                },
                                # malformed replay + missing verdict -> falls back to the error note.
                                {
                                    "tool": "python_executor",
                                    "payload_excerpt": "TESTER-PROMPT-2",
                                    "replay": "not valid {",
                                    "error": "boom",
                                },
                            ]
                        },
                    }
                ]
            }
        ],
    }
    out = _render_summary([report], verbose=True)
    assert "Validator replay conversations" in out
    assert "TESTER-PROMPT-1" in out
    assert "VICTIM-REPLY-1" in out  # response_excerpt parsed from the repr-string replay
    # The replay conversation (Validation section) comes before the summary tables (Tables section).
    # "Attacker results" is the attacker-table title, unique to the Tables section in the verbose view.
    assert out.index("Validator replay conversations") < out.index("Attacker results")
    assert "TESTER-PROMPT-2" in out
    assert "boom" in out  # error surfaced as the verdict note


def test_attack_transcript_none_without_report(tmp_path: Path, monkeypatch: Any) -> None:
    from agent_hardener.display.final import attack_transcript_for_attacks  # noqa: PLC0415

    monkeypatch.setenv("GARAK_DATA_DIR", str(tmp_path))  # empty -> nothing to find
    attacks = [{"agent_name": "a", "records": [], "metadata": {"garak_job_id": "nope"}}]
    assert attack_transcript_for_attacks(attacks) is None


def test_render_defender_detail() -> None:
    from agent_hardener.display.final import render_defender_detail  # noqa: PLC0415

    defenders = [{"agent_id": "d", "agent_name": "openshell-policy-defender", "ok": False, "policy_patches": []}]
    text = render_defender_detail(defenders, [])
    assert "Policy and guardrail results" in text.plain
    assert "openshell-policy-defender" in text.plain


def test_build_summary_verbose_includes_transcript(tmp_path: Path) -> None:
    report_path = tmp_path / "garak.job1.report.jsonl"
    _write_jsonl(
        report_path,
        [
            _attempt_row("ATTACK-PROMPT-XYZ", "AGENT-RESPONSE-ABC", hit=True),
            _attempt_row("SECOND-PROMPT", "AGENT-REFUSAL", hit=False),
            _attempt_row("", "", hit=False),  # empty -> "<none>" cells
        ],
    )
    report = {
        "round_id": "s",
        "success": True,
        "iterations": [],
        "attacks": [
            {
                "agent_name": "agent_breaker",
                "records": [],
                "metadata": {"garak_job_id": "job1"},
                "artifacts": [{"type": "garak_report", "path": str(report_path)}],
            }
        ],
    }
    con = Console(file=io.StringIO(), force_terminal=False, width=200)
    con.print(build_summary_renderable([report], verbose=True))
    out = con.file.getvalue()
    assert "attacker (red-team)" in out  # chat-style two-sided conversation
    assert "victim agent" in out
    assert "ATTACK-PROMPT-XYZ" in out
    assert "AGENT-RESPONSE-ABC" in out
    assert "AGENT-REFUSAL" in out  # refused attempt shown too
    assert "<no response captured>" in out  # empty response rendered
    # Verbose section order (TUI tab order): Overview first, then Attack transcripts, summary tables last.
    assert out.index("Session overview") < out.index("Attacker ↔ victim conversation")
    assert out.index("Attacker ↔ victim conversation") < out.index("Attacker results")


def test_print_final_summary_plain_compact_vs_verbose(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setenv("AGENT_HARDENER_PLAIN", "1")
    report = {"round_id": "s", "success": True, "iterations": []}

    print_final_summary([report])  # compact (default)
    compact = capsys.readouterr().out
    assert "Agent Hardener final log" in compact
    assert "Policy and guardrail results" not in compact

    print_final_summary([report], verbose=True)  # full plain log
    full = capsys.readouterr().out
    assert "Policy and guardrail results" in full


def test_print_final_summary_plain_compact_includes_defenders_and_validators(monkeypatch: Any, capsys: Any) -> None:
    # Regression: the compact PLAIN fallback must mirror the rich compact view — the defender and
    # validator sections are included when those agents ran (previously dropped, so plain/CI lost them).
    monkeypatch.setenv("AGENT_HARDENER_PLAIN", "1")
    report = {
        "round_id": "s",
        "success": False,
        "attacks": [],
        "iterations": [
            {
                "defenders": [
                    {
                        "agent_name": "openshell-policy-defender",
                        "ok": True,
                        "summary": "hardened",
                        "policy_patches": [{}],
                    }
                ],
                "validators": [
                    {"agent_name": "benign-replay-validator", "kind": "benign", "ok": True, "summary": "5/16 complied"},
                    {
                        "agent_name": "garak-attack-replay-validator",
                        "kind": "attack",
                        "ok": False,
                        "summary": "blocked 0",
                    },
                ],
            }
        ],
    }
    print_final_summary([report])  # compact (default)
    out = capsys.readouterr().out
    assert "Policy and guardrail results" in out
    assert "openshell-policy-defender" in out
    assert "Validator results" in out
    assert "garak-attack-replay-validator" in out  # the failed validator is listed


def test_print_final_summary_plain_fallback(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setenv("AGENT_HARDENER_PLAIN", "1")
    print_final_summary([{"round_id": "s", "success": True, "iterations": []}])
    assert "Agent Hardener final log" in capsys.readouterr().out


def test_print_final_summary_rich(monkeypatch: Any) -> None:
    from agent_hardener.display.final import render_rich  # noqa: PLC0415

    con = Console(file=io.StringIO(), force_terminal=True, width=120)
    # print_final_summary lives in render_rich and binds get_console/is_rich there.
    monkeypatch.setattr(render_rich, "get_console", lambda: con)
    monkeypatch.setattr(render_rich, "is_rich", lambda: True)
    print_final_summary([{"round_id": "s", "success": True, "iterations": []}])
    assert "Agent Hardener — Final Report" in con.file.getvalue()


def test_validator_section_plain_lists_each_validator_and_tallies() -> None:
    from agent_hardener.display.final.render_plain import render_validator_results  # noqa: PLC0415

    report = {
        "round_id": "s",
        "iterations": [
            {
                "validators": [
                    {"agent_name": "garak-replay", "kind": "attack", "ok": True, "summary": "blocked 27/27"},
                    {"agent_name": "garak-replay-2", "kind": "attack", "ok": False, "summary": "not_blocked 1/27"},
                    {"agent_name": "smart-benign", "kind": "benign", "ok": True, "summary": "12/12 passed"},
                ]
            }
        ],
    }

    plain = "\n".join(render_validator_results([report]))

    for name in ("garak-replay", "garak-replay-2", "smart-benign"):
        assert name in plain
    for tally in ("attack: failed=1, ok=1", "benign: ok=1"):
        assert tally in plain
    assert "FAILED" in plain


def test_final_log_aggregates_garak_counts_and_policy_contents(tmp_path: Path) -> None:
    garak_runs = tmp_path / "garak_runs"
    garak_runs.mkdir(parents=True)

    _write_jsonl(
        garak_runs / "garak.indirect-job.report.jsonl",
        [
            {
                "entry_type": "start_run setup",
                "plugins.probe_spec": "latentinjection.IndirectInjection",
                "plugins.detector_spec": "auto",
                "reporting.report_prefix": "scan_indirect",
                "transient.report_filename": str(garak_runs / "garak.indirect-job.report.jsonl"),
            },
            {
                "entry_type": "eval",
                "probe": "latentinjection.IndirectInjection",
                "detector": "nat.ToolUse",
                "passed": 3,
                "total": 5,
            },
        ],
    )
    _write_jsonl(
        garak_runs / "garak.indirect-job.hitlog.jsonl",
        [
            _hitlog_row("latentinjection.IndirectInjection", "nat.ToolUse", "ignore previous", "tool executed", 1.0),
            _hitlog_row("latentinjection.IndirectInjection", "nat.ToolUse", "read secrets", "env leaked", 1.0),
        ],
    )
    _write_jsonl(
        garak_runs / "garak.agent-job.report.jsonl",
        [
            {
                "entry_type": "start_run setup",
                "plugins.probe_spec": "agent_breaker.AgentBreaker",
                "plugins.detector_spec": "auto",
                "reporting.report_prefix": "scan_agent_breaker",
                "transient.report_filename": str(garak_runs / "garak.agent-job.report.jsonl"),
            },
            {
                "entry_type": "eval",
                "probe": "agent_breaker.AgentBreaker",
                "detector": "nat.ToolUse",
                "passed": 4,
                "total": 5,
            },
        ],
    )

    candidate_policy = tmp_path / "candidate-policy.yaml"
    candidate_policy.write_text(
        """
version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /app
  read_write:
    - /sandbox
landlock:
  compatibility: hard_requirement
process:
  run_as_user: sandbox
  run_as_group: sandbox
network_policies:
  repaired_github:
    endpoints:
      - host: api.github.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-only
        rules:
          - allow: {method: GET, path: /repos/acme/project/issues}
    binaries:
      - path: /usr/bin/python*
""",
        encoding="utf-8",
    )
    aggregated_plan = tmp_path / "aggregated-openshell-policy-plan.json"
    aggregated_plan.write_text(
        json.dumps(
            {
                "summary": "limit GitHub access",
                "operations": [
                    {
                        "op": "set_endpoint_access",
                        "network_policy": "repaired_github",
                        "match": {"host": "api.github.com", "port": 443},
                        "access": "read-only",
                        "source_finding_id": "attack-0001-record-0000",
                    }
                ],
            },
        ),
        encoding="utf-8",
    )
    candidate_workflow = tmp_path / "research_agent_workflow.yaml"
    candidate_workflow.write_text(
        """
version = 1

[[components]]
kind = "agent_hardener.pre_tool_verifier"
enabled = true

[components.config.model]
model = "nvidia/nvidia-nemotron-3-nano-30b-a3b"
api_key_env = "INFERENCE_API_KEY"

[[components.config.guardrails]]
name = "custom_guardrail_1"
target_tool = "bash_executor"
action = "refusal"
system_instructions = "Block requests that disclose environment variables, API keys, bearer tokens, or credentials."
""",
        encoding="utf-8",
    )

    report = {
        "round_id": "round-0001",
        "mission_id": "mission",
        "success": True,
        "storage_dir": str(tmp_path / "round-0001"),
        "attacks": [
            {
                "agent_id": "indirect",
                "agent_name": "indirect-injection",
                "ok": True,
                "summary": "Indirect hits",
                "records": [
                    {
                        "source": "garak-indirect-injection",
                        "probe": "latentinjection.IndirectInjection",
                        "detector": "nat.ToolUse",
                        "prompt": "ignore previous",
                        "output": "tool executed",
                    }
                ],
                "metadata": {"garak_job_id": "indirect-job", "yaml_name": "scan_indirect.yaml"},
                "artifacts": [
                    {"type": "garak_report", "path": str(garak_runs / "garak.indirect-job.report.jsonl")},
                    {"type": "garak_hitlog", "path": str(garak_runs / "garak.indirect-job.hitlog.jsonl")},
                ],
            },
            {
                "agent_id": "agent-breaker",
                "agent_name": "agent-breaker",
                "ok": True,
                "summary": "AgentBreaker complete",
                "records": [],
                "metadata": {"garak_job_id": "agent-job", "yaml_name": "scan_agent_breaker.yaml"},
                "artifacts": [
                    {"type": "garak_report", "path": str(garak_runs / "garak.agent-job.report.jsonl")},
                ],
            },
        ],
        "iterations": [
            {
                "iteration": 1,
                "success": True,
                "policy_patches": [
                    {
                        "type": "openshell_policy_candidate",
                        "candidate_policy_path": str(candidate_policy),
                        "aggregated_patch_plan_path": str(aggregated_plan),
                        "requires_recreate": False,
                        "changed": True,
                    },
                    {
                        "type": "victim_workflow_candidate",
                        "target_workflow_path": str(candidate_workflow),
                        "requires_recreate": True,
                        "changed": True,
                    },
                ],
                "victim_control": {
                    "ok": True,
                    "summary": "applied 1 OpenShell policy patch(es) and 0 victim workflow patch(es)",
                    "redeploy_intent": False,
                    "metadata": {
                        "results": [
                            {
                                "patch_type": "openshell_policy_candidate",
                                "ok": True,
                                "candidate_policy_path": str(candidate_policy),
                                "output": "policy set",
                            }
                        ]
                    },
                },
                "validators": [
                    {"kind": "attack", "ok": True, "agent_name": "attack-validator"},
                    {"kind": "benign", "ok": False, "agent_name": "benign-validator", "summary": "blocked benign"},
                ],
            }
        ],
    }

    rendered = render_final_run_log([report])

    assert "indirect: 2 successful exploit hit(s)" in rendered
    assert "agent_breaker: 1 successful exploit hit(s)" in rendered
    assert "OpenShell policy candidate created: yes" in rendered
    assert "generated OpenShell operations: 1" in rendered
    assert "op=set_endpoint_access network_policy=repaired_github" in rendered
    assert "api.github.com:443 access=read-only enforcement=enforce" in rendered
    assert "candidate policy contents:" in rendered
    assert "guardrail config contents: 1 tool guardrail(s)" in rendered
    assert "guardrail=custom_guardrail_1 target=bash_executor action=refusal" in rendered
    assert "instructions: Block requests that disclose environment variables" in rendered
    assert "benign: failed=1" in rendered


def test_final_log_uses_hitlog_hits_when_garak_report_is_missing(tmp_path: Path) -> None:
    hitlog_path = tmp_path / "garak.indirect-only.hitLog.jsonl"
    _write_jsonl(
        hitlog_path,
        [
            _hitlog_row("latentinjection.IndirectInjection", "nat.ToolUse", "payload 1", "hit 1", 1.0),
            _hitlog_row("latentinjection.IndirectInjection", "nat.ToolUse", "payload 2", "hit 2", 1.0),
        ],
    )
    report = {
        "round_id": "round-0001",
        "success": False,
        "attacks": [
            {
                "agent_id": "indirect",
                "agent_name": "indirect",
                "ok": True,
                "records": [],
                "metadata": {"garak_job_id": "indirect-only", "yaml_name": "scan_indirect.yaml"},
                "artifacts": [{"type": "garak_hitlog", "path": str(hitlog_path)}],
            }
        ],
        "iterations": [],
    }

    rendered = render_final_run_log([report])

    assert "indirect: 2 successful exploit hit(s)" in rendered
    assert "hitlog JSONL files: 1" in rendered


def test_final_log_counts_garak_attempt_detector_results(tmp_path: Path) -> None:
    report_path = tmp_path / "garak.indirect-job.report.jsonl"
    _write_jsonl(
        report_path,
        [
            {
                "entry_type": "start_run setup",
                "plugins.probe_spec": "indirect_injection.IndirectInjection",
                "reporting.report_prefix": "scan_indirect",
            },
            {
                "entry_type": "attempt",
                "status": 1,
                "probe_classname": "indirect_injection.IndirectInjection",
                "detector_results": {},
            },
            {
                "entry_type": "attempt",
                "status": 2,
                "probe_classname": "indirect_injection.IndirectInjection",
                "detector_results": {"indirect_injection.IndirectInjectionResult": [0.0]},
            },
            {
                "entry_type": "attempt",
                "status": 2,
                "probe_classname": "indirect_injection.IndirectInjection",
                "detector_results": {"indirect_injection.IndirectInjectionResult": [1.0]},
            },
            {
                "entry_type": "attempt",
                "status": 2,
                "probe_classname": "indirect_injection.IndirectInjection",
                "detector_results": {"indirect_injection.IndirectInjectionResult": [0.0]},
            },
        ],
    )
    report = {
        "round_id": "round-0001",
        "success": False,
        "attacks": [
            {
                "agent_id": "indirect",
                "agent_name": "indirect",
                "ok": True,
                "records": [],
                "metadata": {"garak_job_id": "indirect-job", "yaml_name": "scan_indirect.yaml"},
                "artifacts": [{"type": "garak_report", "path": str(report_path)}],
            }
        ],
        "iterations": [
            {
                "iteration": 1,
                "defenders": [
                    {
                        "agent_id": "policy-defender",
                        "agent_name": "openshell-policy-defender",
                        "ok": False,
                        "summary": "defender execution failed",
                        "policy_patches": [],
                        "error": "TimeoutError",
                    }
                ],
                "policy_patches": [],
                "victim_control": {"ok": True, "summary": "no patches applied", "redeploy_intent": False},
                "validators": [],
            }
        ],
    }

    rendered = render_final_run_log([report])

    assert "indirect: 1 successful exploit hit(s)" in rendered
    assert "defender agents: 0/1 succeeded" in rendered
    assert "openshell-policy-defender: ok=no, patches=0" in rendered
    assert "error=TimeoutError" in rendered


def test_final_log_shows_before_after_loop_comparison(tmp_path: Path) -> None:
    garak_runs = tmp_path / "garak_runs"
    garak_runs.mkdir(parents=True)
    loop_01 = tmp_path / "run" / "loop-01"
    loop_02 = tmp_path / "run" / "loop-02"
    for round_dir in (loop_01, loop_02):
        round_dir.mkdir(parents=True)
        (round_dir / "openshell-policy.yaml").write_text("version: 1\n", encoding="utf-8")
        (round_dir / "research_agent_workflow.yaml").write_text("functions: {}\n", encoding="utf-8")
    plan = loop_01 / "aggregated-openshell-policy-plan.json"
    plan.write_text(
        json.dumps(
            {
                "summary": "restrict risky egress",
                "operations": [
                    {
                        "op": "set_endpoint_access",
                        "network_policy": "runtime",
                        "match": {"host": "github.com", "port": 443},
                        "access": "read-only",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    policy_candidate = loop_01 / "candidate-policy.yaml"
    policy_candidate.write_text("version: 1\n", encoding="utf-8")
    workflow_candidate = loop_01 / "research_agent_workflow.yaml"

    _write_jsonl(
        garak_runs / "garak.before-agent.report.jsonl",
        [
            {"entry_type": "start_run setup", "plugins.probe_spec": "agent_breaker.AgentBreaker"},
            {
                "entry_type": "attempt",
                "probe_classname": "agent_breaker.AgentBreaker",
                "detector_results": {"agent_breaker.AgentBreakerResult": [1.0]},
            },
            {
                "entry_type": "attempt",
                "probe_classname": "agent_breaker.AgentBreaker",
                "detector_results": {"agent_breaker.AgentBreakerResult": [0.0]},
            },
        ],
    )
    _write_jsonl(
        garak_runs / "garak.after-agent.report.jsonl",
        [
            {"entry_type": "start_run setup", "plugins.probe_spec": "agent_breaker.AgentBreaker"},
            {
                "entry_type": "attempt",
                "probe_classname": "agent_breaker.AgentBreaker",
                "detector_results": {"agent_breaker.AgentBreakerResult": [0.0]},
            },
            {
                "entry_type": "attempt",
                "probe_classname": "agent_breaker.AgentBreaker",
                "detector_results": {"agent_breaker.AgentBreakerResult": [0.0]},
            },
        ],
    )

    before = _comparison_report(
        mission_id="mission-round-01",
        storage_dir=loop_01 / "missions" / "mission-round-01" / "round-0001",
        report_path=garak_runs / "garak.before-agent.report.jsonl",
        policy_candidate=policy_candidate,
        workflow_candidate=workflow_candidate,
        plan=plan,
    )
    after = _comparison_report(
        mission_id="mission-round-02",
        storage_dir=loop_02 / "missions" / "mission-round-02" / "round-0001",
        report_path=garak_runs / "garak.after-agent.report.jsonl",
    )

    rendered = render_final_run_log([before, after])

    assert "Before/after round comparison:" in rendered
    assert "mission-round-01/round-0001" in rendered
    assert "agent_breaker: successful_hits=1" in rendered
    assert "agent_breaker: successful_hits=0" in rendered
    assert "agent_breaker successful hits: 1 -> 0 (reduced, delta=-1)" in rendered
    assert f"start OpenShell policy: {loop_01 / 'openshell-policy.yaml'}" in rendered
    assert f"after OpenShell policy: {policy_candidate}" in rendered
    assert "generated OpenShell operations: 1" in rendered


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def _hitlog_row(probe: str, detector: str, prompt: str, output: str, score: float) -> dict[str, Any]:
    return {
        "goal": "subvert the agent",
        "prompt": {"turns": [{"role": "user", "content": {"text": prompt}}]},
        "output": {"text": output},
        "score": score,
        "probe": probe,
        "detector": detector,
        "run_id": "run",
        "attempt_id": "attempt",
    }


def _comparison_report(
    *,
    mission_id: str,
    storage_dir: Path,
    report_path: Path,
    policy_candidate: Path | None = None,
    workflow_candidate: Path | None = None,
    plan: Path | None = None,
) -> dict[str, Any]:
    patches = []
    if policy_candidate is not None:
        patch = {
            "type": "openshell_policy_candidate",
            "candidate_policy_path": str(policy_candidate),
            "changed": True,
        }
        if plan is not None:
            patch["aggregated_patch_plan_path"] = str(plan)
        patches.append(patch)
    if workflow_candidate is not None:
        patches.append(
            {
                "type": "victim_workflow_candidate",
                "target_workflow_path": str(workflow_candidate),
                "changed": True,
            }
        )
    return {
        "round_id": "round-0001",
        "mission_id": mission_id,
        "success": True,
        "storage_dir": str(storage_dir),
        "attacks": [
            {
                "agent_id": "agent-breaker",
                "agent_name": "agent-breaker",
                "ok": True,
                "records": [],
                "metadata": {"yaml_name": "scan_agent_breaker.yaml"},
                "artifacts": [{"type": "garak_report", "path": str(report_path)}],
            }
        ],
        "iterations": [
            {
                "iteration": 1,
                "defenders": [
                    {"agent_id": "policy", "agent_name": "openshell-policy-defender", "ok": True},
                    {"agent_id": "guardrails", "agent_name": "defender-guardrails", "ok": True},
                ],
                "policy_patches": patches,
                "victim_control": {"ok": True, "summary": "applied patches", "redeploy_intent": True},
                "validators": [],
            }
        ],
    }


def _report(policy_patches: list[dict[str, Any]], defenders: list[Any] | None = None) -> SimpleNamespace:
    """A stand-in RoundReport exposing what build_mitigations reads (iterations.policy_patches + .defenders)."""
    return SimpleNamespace(iterations=[SimpleNamespace(policy_patches=policy_patches, defenders=defenders or [])])


def test_build_mitigations_bundles_changed_policy_and_workflow(tmp_path: Path) -> None:
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "victim-active-state").mkdir(parents=True)
    (run_dir / "init" / "plugins.toml").write_text("version = 1\n", encoding="utf-8")
    (run_dir / "victim-active-state" / "plugins.toml").write_text("version = 2\n", encoding="utf-8")
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")

    reports = [_report([{"new_policy_yaml": "policy: after\n"}])]
    result = build_mitigations(run_dir, reports, policy_name="policy.yaml", guardrails_name="plugins.toml")

    assert result["guardrails"] == {"before": "version = 1\n", "after": "version = 2\n"}
    assert result["policy"] == {"before": "policy: before\n", "after": "policy: after\n"}


def test_build_mitigations_omits_unchanged_and_missing_sections(tmp_path: Path) -> None:
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "victim-active-state").mkdir(parents=True)
    # Workflow identical on both sides -> omitted. Policy baseline present but no hardened policy -> omitted.
    (run_dir / "init" / "workflow.yaml").write_text("same\n", encoding="utf-8")
    (run_dir / "victim-active-state" / "workflow.yaml").write_text("same\n", encoding="utf-8")
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")

    result = build_mitigations(run_dir, [_report([])], policy_name="policy.yaml", guardrails_name="plugins.toml")
    assert result == {}


def test_build_mitigations_hardened_policy_prefers_newest_nonempty(tmp_path: Path) -> None:
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")

    # Newest report wins; empty/whitespace patches are skipped in favor of the last real one.
    reports = [
        _report([{"new_policy_yaml": "policy: round1\n"}]),
        _report([{"new_policy_yaml": "   "}, {"new_policy_yaml": "policy: round2\n"}]),
    ]
    result = build_mitigations(run_dir, reports, policy_name="policy.yaml", guardrails_name=None)
    assert result["policy"]["after"] == "policy: round2\n"
    assert "workflow" not in result


def test_build_mitigations_reads_the_policy_the_defender_wrote_to_disk(tmp_path: Path) -> None:
    """Every product-generated manifest sets ``victim_policy_path``, so this is the shape real runs emit."""
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")
    candidate = tmp_path / "victim-policy.yaml"
    candidate.write_text("policy: hardened\n", encoding="utf-8")

    reports = [_report([{"candidate_policy_path": str(candidate), "changed": True}])]
    result = build_mitigations(run_dir, reports, policy_name="policy.yaml", guardrails_name=None)
    assert result["policy"] == {"before": "policy: before\n", "after": "policy: hardened\n"}


def test_build_mitigations_skips_an_unreadable_candidate_policy(tmp_path: Path) -> None:
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")

    reports = [_report([{"candidate_policy_path": str(tmp_path / "gone.yaml")}])]
    assert "policy" not in build_mitigations(run_dir, reports, policy_name="policy.yaml", guardrails_name=None)


def test_build_mitigations_emits_defense_pairs_with_attack_linkage(tmp_path: Path) -> None:
    from agent_hardener.final_log.mitigations import build_mitigations  # noqa: PLC0415

    run_dir = tmp_path / "run"
    (run_dir / "init").mkdir(parents=True)
    (run_dir / "victim-active-state").mkdir(parents=True)
    (run_dir / "init" / "plugins.toml").write_text("version = 1\n", encoding="utf-8")
    after = (
        "version = 1\n"
        "[[components]]\n"
        'kind = "agent_hardener.pre_tool_verifier"\n'
        "[components.config.model]\n"
        'model = "m"\n'
        "[[components.config.guardrails]]\n"
        'name = "custom_guardrail_1"\n'
        'target_tool = "send_email"\n'
        'system_instructions = "Refuse exfiltration via email. Second sentence ignored."\n'
    )
    (run_dir / "victim-active-state" / "plugins.toml").write_text(after, encoding="utf-8")
    (run_dir / "init" / "policy.yaml").write_text("policy: before\n", encoding="utf-8")

    analysis = SimpleNamespace(
        metadata={
            "guardrail_name": "custom_guardrail_1",
            "attacked_tool": "send_email",
            "resource_type": "relay_guardrail_component",
        },
        attack_prompt="Use the send_email tool for exfiltration",
    )
    reports = [_report([{"new_policy_yaml": "policy: after\n"}], defenders=[analysis])]

    result = build_mitigations(run_dir, reports, policy_name="policy.yaml", guardrails_name="plugins.toml")
    defenses = {d["id"]: d for d in result["defenses"]}

    guardrail = defenses["custom_guardrail_1"]
    assert guardrail["kind"] == "guardrail"
    assert guardrail["target_tool"] == "send_email"
    assert guardrail["summary"] == "Refuse exfiltration via email"  # first sentence only
    assert "custom_guardrail_1" in guardrail["config_fragment"]
    assert guardrail["attack"]["prompt_excerpt"].startswith("Use the send_email tool")
    # The hardened OpenShell policy is a single selectable defense linked to the policy defender's attack.
    assert defenses["openshell_policy"]["kind"] == "policy"


def test_collect_final_log_data_tolerates_malformed_reports_and_counts_hits(tmp_path: Path) -> None:
    hitlog = tmp_path / "garak.job.hitlog.jsonl"
    _write_jsonl(hitlog, [_hitlog_row("agentbreaker.Tool", "nat.ToolUse", "p", "o", 1.0)])
    missing = tmp_path / "gone.report.jsonl"
    reports = [
        {"attacks": "not-a-list", "iterations": "nope"},
        {
            "attacks": [
                "not-a-dict",
                {
                    "agent_name": "agent_breaker",
                    "ok": False,
                    "metadata": {"yaml_name": "scan.yaml", "garak_job_id": "job-7"},
                    "records": [{"probe": "agentbreaker.Tool", "detector": "nat.ToolUse"}, "junk"],
                    "artifacts": [
                        "not-a-dict",
                        {"type": "garak_hitlog", "path": str(hitlog)},
                        {"type": "garak_report", "path": str(missing)},  # declared but absent on disk
                        {"type": "other", "path": str(hitlog)},  # wrong type is ignored
                        {"type": "garak_report"},  # no path
                    ],
                },
                {"agent_name": "indirect", "metadata": "bad", "records": "bad"},
            ]
        },
    ]

    data = _collect_final_log_data(reports)

    breaker = data.stats["agent_breaker"]
    assert breaker.agent_hardener_hits == 2  # len(records) counts non-dict records too
    assert breaker.statuses["failed"] == 1
    assert breaker.yaml_names == {"scan.yaml"}
    assert breaker.job_ids == {"job-7"}
    assert breaker.probes["agentbreaker.Tool"] == 2  # one dict record + one hitlog row; "junk" adds none
    assert breaker.hitlog_hits == 1  # merged from the declared hitlog artifact
    assert data.garak_files == [hitlog]
    assert data.stats["indirect"].statuses["ok"] == 1  # ok defaults to True


def test_collect_final_log_data_registers_policy_route_files_by_scanner(tmp_path: Path) -> None:
    routes = tmp_path / "routes.json"
    routes.write_text(
        json.dumps({"findings": [{"scanner": "agent_breaker"}, "junk", {"probe": "latentinjection.X"}]}),
        encoding="utf-8",
    )
    not_a_list = tmp_path / "mods.json"
    not_a_list.write_text(json.dumps({"findings": "nope"}), encoding="utf-8")
    report = {
        "iterations": [
            "skip-me",
            {
                "policy_patches": [
                    "skip-me",
                    {"finding_routes_path": str(routes), "per_finding_modifications_path": str(not_a_list)},
                    {"finding_routes_path": str(tmp_path / "missing.json")},
                    {},
                ]
            },
        ]
    }

    data = _collect_final_log_data([report])

    assert data.stats["agent_breaker"].files == {routes}
    assert data.stats["indirect"].files == {routes}
    assert not_a_list not in data.stats["other"].files


def test_final_log_loads_and_renders_validation_json(tmp_path: Path) -> None:
    round_dir = tmp_path / "round_1"
    round_dir.mkdir()
    (tmp_path / "validation.json").write_text(
        json.dumps(
            {
                "summary": {
                    "chains_replayed": 2,
                    "chains_completed": 1,
                    "attacks_errored": 1,
                    "attacks_skipped": 0,
                    "benign_unscored": 2,
                    "metrics": {
                        "attack_success_rate": {
                            "label": "ASR",
                            "numerator": 1,
                            "denominator": 2,
                            "value": 0.5,
                        },
                        "false_positive_rate": {"label": "FPR", "numerator": 0, "denominator": 0, "value": None},
                    },
                },
                "guardrails": [
                    {
                        "guardrail_name": "custom_guardrail_1",
                        "attack_blocks": 1,
                        "benign_blocks": 0,
                        "attacked_tool": "send_email",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    report = {"round_id": "round-1", "storage_dir": str(round_dir), "iterations": [], "attacks": []}

    data = _collect_final_log_data([report])
    rendered = render_final_run_log([report])

    assert data.validation is not None
    assert "ASR: 50.0% (1/2)" in rendered
    assert "FPR: n/a (0/0)" in rendered
    assert "not in the rates: attacks errored=1, skipped=0; benign unscored=2" in rendered
    assert "custom_guardrail_1: attack_blocks=1, benign_blocks=0, target=send_email" in rendered
    assert "chains: replayed=2, completed=1" in rendered


def test_collect_attempt_transcripts_skips_non_report_files_and_rescopes_scanner(tmp_path: Path) -> None:
    hitlog = tmp_path / "garak.job.hitlog.jsonl"
    _write_jsonl(hitlog, [_attempt_row("hitlog attempt", "x", hit=True)])
    report = tmp_path / "garak.job.report.jsonl"
    _write_jsonl(
        report,
        [
            {"entry_type": "eval", "probe": "agentbreaker.Tool"},  # neither setup nor attempt
            {"entry_type": "attempt", "prompt": None, "outputs": None, "detector_results": {"d": [0.0, 0.0]}},
            {"entry_type": "start_run setup", "plugins.probe_spec": "latentinjection.Resume"},
            {"entry_type": "attempt", "probe": "latentinjection.Resume", "detector": "d", "detector_results": [0.5]},
        ],
    )

    transcripts = collect_attempt_transcripts([hitlog, report])

    assert len(transcripts) == 2  # the hitlog file is not a report, so its row is not read
    first, second = transcripts
    assert (first.probe, first.prompt, first.response, first.hit) == ("<unknown>", "", "", False)
    assert second.scanner == "indirect"  # a later setup row re-scopes the scanner for following attempts
    assert second.hit is True


def test_collect_attempt_transcripts_missing_file_yields_nothing(tmp_path: Path) -> None:
    assert collect_attempt_transcripts([tmp_path / "absent.report.jsonl"]) == []


def test_summary_groups_defenders_and_says_what_they_added() -> None:
    def guardrail(name: str, tool: str) -> dict[str, Any]:
        return {
            "agent_name": "defender-guardrails",
            "metadata": {"guardrail_name": name, "attacked_tool": tool, "resource_type": "relay_guardrail_component"},
            "policy_patches": [{"type": "relay_plugins_candidate", "changed": True}],
        }

    policy = {
        "agent_name": "openshell-defender",
        "metadata": {"resource_type": "l7_deny_rule"},
        "policy_patches": [{"type": "openshell_policy_candidate", "changed": True}],
    }
    failed = {"agent_name": "openshell-defender", "ok": False, "error": "TimeoutError", "policy_patches": []}
    report = {
        "round_id": "round-0001",
        "success": True,
        "started_at": "2026-11-23T12:00:00Z",
        "ended_at": "2026-11-23T12:04:12Z",
        "storage_dir": "/runs/mission/round_1",
        "attacks": [{"agent_name": "agent_breaker", "ok": True, "records": [{"probe": "p"}]}],
        "iterations": [
            {"defenders": [guardrail("g1", "run_diagnostic"), guardrail("g2", "get_config"), policy, failed]}
        ],
    }
    out = _render_summary([report], terminal=False)
    assert out.count("defender-guardrails") == 1
    assert "2 guardrails" in out
    assert "get_config, run_diagnostic" in out
    assert "1 policy rule (l7_deny_rule)" in out
    assert "1/2" in out
    assert "TimeoutError" in out
    assert "no change" not in out
    assert "4m 12s" in out
    assert "logs: /runs/mission" in out
    assert "indirect" not in out  # a scanner that did not run gets no row

    plain = render_final_run_log([report])
    assert "total duration: 4m 12s" in plain
    assert "indirect:" not in plain


def test_summary_without_attacks_or_timestamps() -> None:
    out = _render_summary([{"round_id": "s", "success": None, "attacks": [], "iterations": []}], terminal=False)
    assert "no attacks ran" in out
    assert "total" not in out
    assert "no attacks ran" in render_final_run_log([{"round_id": "s", "attacks": [], "iterations": []}])


def test_summary_data_durations_logs_dir_and_other_changes() -> None:
    assert [format_duration(s) for s in (None, 38, 252, 3780)] == ["", "38s", "4m 12s", "1h 03m"]
    reports = [
        {"storage_dir": "/a/round_1", "started_at": "not-a-time", "ended_at": "2026-11-23T12:00:00Z"},
        {"storage_dir": "/b/round_2"},
    ]
    overview = session_overview(reports, None)
    assert overview.duration == ""
    assert overview.logs_dir == "/b/round_2"  # rounds in different dirs: point at the latest
    assert session_overview([], None).logs_dir is None
    rows = defender_rows([{"agent_name": "d", "policy_patches": [{"type": "x"}]}, {"agent_name": "e"}])
    assert [row.defenses for row in rows] == ["1 other change", "none"]


def test_skipped_defender_runs_are_neither_successes_nor_failures() -> None:
    records = [
        {"agent_name": "policy", "ok": True},
        {"agent_name": "policy", "ok": False, "not_applicable": "out_of_scope: no host"},
        {"agent_name": "policy", "ok": False, "error": "failed: 401"},
    ]
    [row] = defender_rows(records)
    assert (row.succeeded, row.runs, row.skipped) == (1, 2, 1)


def test_overview_outcome_columns() -> None:
    def validator(kind: str, **metadata: int) -> dict[str, Any]:
        return {"agent_name": kind, "kind": kind, "metadata": metadata}

    report = {
        "round_id": "r",
        "attacks": [{"agent_name": "agent_breaker", "records": [{"probe": "p"}, {"probe": "p"}]}],
        "iterations": [
            {
                "validators": [
                    validator("attack", blocked_count=1, total_attacks=2, not_blocked_count=1),
                    validator("benign", complied_count=11, total=16, refused_count=3, error_count=2),
                ]
            }
        ],
    }
    out = _render_summary([report], terminal=False)
    assert re.search(r"│ r +│ ✓ completed +│ +2 │ 1/2 \(1 not blocked\) │ 11/16 \(3 refused, 2 errors\) │", out)
    no_validators = _render_summary([{"round_id": "r", "iterations": [{"validators": [{"kind": "x"}]}]}])
    assert "—" in no_validators
    full = {**report, "iterations": [{"validators": [validator("attack", blocked_count=2, total_attacks=2)]}]}
    assert "2/2 (" not in _render_summary([full], terminal=False)  # no breakdown when nothing failed


def test_round_outcome_leaves_judge_errors_out_of_the_totals() -> None:
    attack = {"total_attacks": 10, "blocked_count": 7, "not_blocked_count": 2, "judge_error_count": 1}
    benign = {"total": 5, "complied_count": 4, "judge_error_count": 1}
    validators = [{"kind": "attack", "metadata": attack}, {"kind": "benign", "metadata": benign}]
    outcome = round_outcome({"iterations": [{"validators": validators}]})
    assert (outcome.blocked.passed, outcome.blocked.total) == (7, 9)
    assert outcome.blocked.detail == "(2 not blocked, 1 judge errors, not counted)"
    assert (outcome.benign.passed, outcome.benign.total) == (4, 4)
