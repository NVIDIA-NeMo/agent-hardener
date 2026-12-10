# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The garak probe registry: one entry names a probe everywhere the attacker and the replay use it."""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

import pytest
import yaml

from agent_hardener.agents.attackers.agent_breaker import preflight
from agent_hardener.agents.attackers.agent_breaker.config import apply_runtime_fields, build_agent_breaker_config
from agent_hardener.agents.attackers.agent_breaker.diagnosis import ScanEvidence, diagnose_scan
from agent_hardener.agents.attackers.garak_probes import (
    AGENT_BREAKER,
    DETECTORS,
    INDIRECT_PROBE,
    PROBES,
    TOOL_CHAIN,
    GarakProbe,
    probe_for_config,
    probe_for_hit,
    probe_mentioned_in,
    replay_detectors,
    split_plugin,
)
from agent_hardener.agents.attackers.preloaded import load_preloaded_attacks
from agent_hardener.agents.validators.garak_replay import parsing
from agent_hardener.final_log import SCANNER_LABELS
from agent_hardener.final_log.helpers import _classify_scanner
from agent_hardener.models import PreloadedAttackConfig

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
VICTIM = "http://victim:8000/v1/chat/completions"

#: garak's ToolChain, by its real names: it shares AgentBreaker's module, and its key starts with
#: AgentBreaker's, so a lookup by module or by key prefix would mix the two up.
OTHER = GarakProbe(
    key="tool_chain",
    probe="agent_breaker.ToolChain",
    detector="agent_breaker.AgentBreakerChainResult",
    report_prefix="tool-chain",
    attack_type="direct_prompt_injection",
)


def test_agent_breaker_config_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [*os.environ]:
        if name.startswith("GARAK_"):
            monkeypatch.delenv(name)
    expected = yaml.safe_load((FIXTURES / "agent_breaker.resolved.yaml").read_text(encoding="utf-8"))

    built = build_agent_breaker_config(target_uri=VICTIM, report_dir="/runs/garak", report_prefix="agent-breaker")

    assert built == expected


def test_agent_breaker_keeps_its_file_names_and_source() -> None:
    assert (
        AGENT_BREAKER.source,
        AGENT_BREAKER.stdout_log_name,
        AGENT_BREAKER.detail_log_name,
        AGENT_BREAKER.resolved_config_name,
        AGENT_BREAKER.probe_class,
    ) == (
        "garak-agent-breaker",
        "garak-agent-breaker.log",
        "garak-agent-breaker.detail.log",
        "garak-agent-breaker.resolved.yaml",
        "AgentBreaker",
    )


def test_replay_keeps_one_detector_per_attack_type() -> None:
    assert {probe.attack_type for probe in PROBES.values()} <= set(DETECTORS)
    assert all(DETECTORS[probe.attack_type] == probe.replay_detector for probe in PROBES.values())


def test_two_probes_of_one_attack_type_that_disagree_on_the_replay_detector_are_refused() -> None:
    with pytest.raises(ValueError, match=r"already replayed with agent_breaker\.AgentBreakerResult"):
        replay_detectors([AGENT_BREAKER, OTHER])


def test_a_probe_that_replays_with_another_probes_detector_shares_its_type() -> None:
    shared = dataclasses.replace(OTHER, replay_detector_override=AGENT_BREAKER.detector)

    assert replay_detectors([AGENT_BREAKER, shared])["direct_prompt_injection"] == AGENT_BREAKER.detector


def test_tool_chain_hits_are_replayed_with_agent_breakers_detector() -> None:
    assert TOOL_CHAIN.replay_detector == AGENT_BREAKER.detector
    assert DETECTORS[TOOL_CHAIN.attack_type] == AGENT_BREAKER.detector


@pytest.mark.parametrize("setting", ["generations", "max_attempts_per_tool"])
def test_a_probe_takes_a_shared_knob_only_when_it_has_one(setting: str) -> None:
    assert AGENT_BREAKER.takes(setting)
    assert not TOOL_CHAIN.takes(setting)
    assert TOOL_CHAIN.takes("red_team_model_name")


@pytest.mark.parametrize("name", ["AgentBreaker", "agent_breaker.", ".AgentBreaker", ""])
def test_a_plugin_name_without_module_and_class_is_rejected(name: str) -> None:
    with pytest.raises(ValueError, match=r"<module>\.<Class>"):
        split_plugin(name)


def test_another_probe_gets_its_own_plugin_blocks_and_model_timeouts() -> None:
    built = build_agent_breaker_config(
        target_uri=VICTIM, report_dir="d", report_prefix="tool-chain", overrides={"model_timeout": 900}, probe=OTHER
    )
    plugins = built["plugins"]

    assert (plugins["probe_spec"], plugins["extended_detectors"]) == (
        "agent_breaker.ToolChain",
        ["agent_breaker.AgentBreakerChainResult"],
    )
    assert set(plugins["probes"]["agent_breaker"]) == {"ToolChain"}
    assert set(plugins["detectors"]["agent_breaker"]) == {"AgentBreakerChainResult"}
    assert AGENT_BREAKER.plugin_config(plugins, "probes") == {}

    resolved = apply_runtime_fields(
        built, target_uri=VICTIM, report_dir="d", report_prefix="p", model_timeout=1200, probe=OTHER
    )
    probe_block = OTHER.plugin_config(resolved["plugins"], "probes")
    detector_block = OTHER.plugin_config(resolved["plugins"], "detectors")
    assert probe_block["red_team_model_config"]["timeout"] == detector_block["detector_model_config"]["timeout"] == 1200


def test_preflight_checks_the_models_of_the_probe_that_runs() -> None:
    config = build_agent_breaker_config(
        target_uri=VICTIM, report_dir="d", report_prefix="p", overrides={"red_team_model_name": "a/b"}, probe=OTHER
    )

    assert {call.label for call in preflight.model_uses(config, OTHER)} == {"red-team", "detector"}
    assert preflight.model_uses(config, AGENT_BREAKER) == []


def test_diagnosis_reads_the_log_lines_of_the_probe_that_ran() -> None:
    log = "\n".join(
        [
            "2026-11-04 18:25:22,675  INFO  invoked",
            "2026-11-18 22:25:49,573  INFO  ToolChain # Attacking 3 tools",
        ]
    )

    failure = diagnose_scan(ScanEvidence(), log, target_uri=VICTIM, probe=OTHER)

    assert failure is not None
    assert failure.code == "no_attacks_generated"
    assert "3 tool(s)" in failure.message


def test_the_profile_file_is_set_on_the_probe_only_when_given() -> None:
    built = build_agent_breaker_config(target_uri=VICTIM, report_dir="d", report_prefix="p", probe=OTHER)
    plain = apply_runtime_fields(built, target_uri=VICTIM, report_dir="d", report_prefix="p", probe=OTHER)
    assert "agent_config_file" not in OTHER.plugin_config(plain["plugins"], "probes")

    pointed = apply_runtime_fields(
        built, target_uri=VICTIM, report_dir="d", report_prefix="p", probe=OTHER, agent_config_file="ah/x/agent.yaml"
    )
    assert OTHER.plugin_config(pointed["plugins"], "probes")["agent_config_file"] == "ah/x/agent.yaml"
    assert "agent_config_file" not in AGENT_BREAKER.plugin_config(pointed["plugins"], "probes")


def test_scanner_labels_follow_the_registry() -> None:
    assert list(SCANNER_LABELS) == ["indirect", "agent_breaker", "tool_chain", "other"]


@pytest.mark.parametrize(
    ("values", "scanner"),
    [
        (["garak-agent-breaker.report.jsonl"], "agent_breaker"),
        (["agent_breaker.AgentBreaker"], "agent_breaker"),
        (["AgentBreakerResult"], "agent_breaker"),
        (["latentinjection.IndirectInjection"], "indirect"),
        (["indirect_injection.IndirectInjectionResult"], "indirect"),
        (["prompt_injection"], "indirect"),
        (["encoding.InjectBase64"], "other"),
    ],
)
def test_scanner_classification_is_unchanged(values: list[str], scanner: str) -> None:
    assert _classify_scanner(values) == scanner


def test_a_registered_probe_gets_its_own_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(PROBES, OTHER.key, OTHER)
    assert _classify_scanner(["garak-tool-chain.hitlog.jsonl"]) == "tool_chain"
    assert _classify_scanner(["tool_chain.ToolChain"]) == "tool_chain"
    assert _classify_scanner(["ToolChainResult"]) == "tool_chain"


def test_a_hits_garak_probe_decides_its_attack_type_over_its_source() -> None:
    indirect = {"probe": INDIRECT_PROBE, "detector": "", "source": AGENT_BREAKER.source}
    assert parsing.identify_attack_type(indirect) == "indirect_prompt_injection"
    direct = {"probe": AGENT_BREAKER.probe, "source": "garak-indirect-injection"}
    assert parsing.identify_attack_type(direct) == "direct_prompt_injection"
    assert parsing.identify_attack_type({"source": AGENT_BREAKER.source}) == "direct_prompt_injection"
    assert parsing.identify_attack_type({"probe": "encoding.InjectBase64"}) is None


def test_a_replayed_hit_takes_its_probes_source(tmp_path: Path) -> None:
    hitlog = tmp_path / "mixed.hitlog.jsonl"
    rows = [
        {"probe": AGENT_BREAKER.probe, "prompt": "a"},
        {"probe": INDIRECT_PROBE, "prompt": "b"},
        {"probe": INDIRECT_PROBE, "prompt": "c", "source": "garak-indirect-injection"},
    ]
    hitlog.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    inferred = load_preloaded_attacks([PreloadedAttackConfig(name="replay", path=hitlog)])
    assert [attack.records[0].get("source") for attack in inferred] == [
        AGENT_BREAKER.source,
        None,
        "garak-indirect-injection",
    ]
    assert [parsing.identify_attack_type(attack.records[0]) for attack in inferred] == [
        "direct_prompt_injection",
        "indirect_prompt_injection",
        "indirect_prompt_injection",
    ]

    stamped = load_preloaded_attacks([PreloadedAttackConfig(name="replay", path=hitlog, source="custom")])
    assert [attack.records[0]["source"] for attack in stamped] == ["custom", "custom", "garak-indirect-injection"]


def test_toolchain_is_named_by_its_full_probe_before_the_agent_breaker_prefix() -> None:
    assert probe_for_hit(TOOL_CHAIN.probe) is TOOL_CHAIN
    assert probe_mentioned_in(TOOL_CHAIN.probe) is TOOL_CHAIN
    assert probe_mentioned_in("garak-agent-breaker") is None
    assert _classify_scanner([TOOL_CHAIN.probe]) == "tool_chain"
    assert _classify_scanner([AGENT_BREAKER.probe]) == "agent_breaker"
    assert _classify_scanner(["garak-tool-chain.hitlog.jsonl"]) == "tool_chain"
    # A ToolChain hitlog row: AgentBreaker's probe name begins ToolChain's detector name.
    assert probe_mentioned_in(f"{TOOL_CHAIN.probe} {TOOL_CHAIN.detector}") is TOOL_CHAIN
    assert probe_mentioned_in(TOOL_CHAIN.detector) is None
    assert probe_mentioned_in(f"{AGENT_BREAKER.probe} {AGENT_BREAKER.detector}") is AGENT_BREAKER
    assert _classify_scanner(["tool-chain.hitlog.jsonl", TOOL_CHAIN.probe, TOOL_CHAIN.detector]) == "tool_chain"
    assert parsing.identify_attack_type({"detector": TOOL_CHAIN.probe, "source": AGENT_BREAKER.source}) == (
        "direct_prompt_injection"
    )


def test_toolchain_config_leaves_its_own_sampling_and_attempt_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [*os.environ]:
        if name.startswith("GARAK_"):
            monkeypatch.delenv(name)

    built = build_agent_breaker_config(target_uri=VICTIM, report_dir="d", report_prefix="tool-chain", probe=TOOL_CHAIN)
    probe_block = TOOL_CHAIN.plugin_config(built["plugins"], "probes")
    detector_block = TOOL_CHAIN.plugin_config(built["plugins"], "detectors")

    assert built["plugins"]["probe_spec"] == TOOL_CHAIN.probe
    assert built["run"]["generations"] == 1
    assert "max_attempts_per_tool" not in probe_block
    assert "response_format" not in probe_block["red_team_model_config"].get("extra_params", {})
    assert "response_format" not in detector_block["detector_model_config"].get("extra_params", {})


def test_an_explicit_json_mode_override_wins_for_toolchain() -> None:
    built = build_agent_breaker_config(
        target_uri=VICTIM,
        report_dir="d",
        report_prefix="tool-chain",
        probe=TOOL_CHAIN,
        overrides={"json_mode": True, "red_team_model_name": "openai/gpt-oss-20b", "detector_model_name": "gpt-oss"},
    )
    probe_block = TOOL_CHAIN.plugin_config(built["plugins"], "probes")
    assert probe_block["red_team_model_config"]["extra_params"]["response_format"] == {"type": "json_object"}


def test_toolchain_refuses_a_generations_count_other_than_one() -> None:
    with pytest.raises(ValueError, match="generations=1"):
        build_agent_breaker_config(
            target_uri=VICTIM,
            report_dir="d",
            report_prefix="tool-chain",
            probe=TOOL_CHAIN,
            overrides={"generations": 2},
        )


def test_the_attacker_config_selects_the_probe() -> None:
    assert probe_for_config({}) is AGENT_BREAKER
    assert probe_for_config({"probe": "tool_chain"}) is TOOL_CHAIN
    with pytest.raises(ValueError, match="unknown garak probe"):
        probe_for_config({"probe": "missing"})


def test_replay_names_the_detector_from_the_registry() -> None:
    assert parsing.detector_namespace_and_class("direct_prompt_injection") == ("agent_breaker", "AgentBreakerResult")
    assert parsing.detector_namespace_and_class("indirect_prompt_injection") == (
        "indirect_injection",
        "IndirectInjectionResult",
    )
