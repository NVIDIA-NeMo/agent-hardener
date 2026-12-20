# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from agent_hardener.agents.attackers.agent_breaker import run_agent_breaker
from agent_hardener.agents.attackers.agent_breaker.config import (
    DETECTOR_SPEC,
    PROBE_SPEC,
    apply_runtime_fields,
    build_agent_breaker_config,
)
from agent_hardener.agents.attackers.tool_calling import run_tool_calling
from agent_hardener.endpoint import EndpointContract
from agent_hardener.errors import ConfigError
from agent_hardener.models import AgentConfig, AgentRunInput, AttackRecord, TargetInput

# --- config builder -----------------------------------------------------------------------


def test_build_agent_breaker_config_defaults() -> None:
    config = build_agent_breaker_config(
        target_uri="http://victim:8000/v1/chat/completions",
        report_dir=".agent-hardener/garak_runs",
        report_prefix="agent-breaker",
    )
    plugins = config["plugins"]
    assert plugins["probe_spec"] == PROBE_SPEC
    assert plugins["extended_detectors"] == [DETECTOR_SPEC]
    assert plugins["generators"]["rest"]["RestGenerator"]["uri"] == "http://victim:8000/v1/chat/completions"
    assert plugins["detectors"]["agent_breaker"]["AgentBreakerResult"]["detector_model_config"]["max_tokens"] == 8192
    assert config["reporting"] == {"report_dir": ".agent-hardener/garak_runs", "report_prefix": "agent-breaker"}


def test_no_status_code_is_skipped_by_default() -> None:
    """Skipping a status code by default would hide a real victim failure.

    The old ``[422]`` was a NAT-ism; Agent Hardener no longer owns the victim's server, so which codes
    mean "it broke" is the victim's business to declare.
    """
    config = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    assert config["plugins"]["generators"]["rest"]["RestGenerator"]["skip_codes"] == []


def test_a_victim_can_declare_its_own_skip_codes() -> None:
    config = build_agent_breaker_config(
        target_uri="http://v", report_dir="d", report_prefix="p", overrides={"skip_codes": [503]}
    )
    assert config["plugins"]["generators"]["rest"]["RestGenerator"]["skip_codes"] == [503]


def test_attacker_sends_the_same_request_shape_as_replay() -> None:
    """Attacker and replay must send the same request shape.

    If the two drift, a "blocked" verdict stops being evidence about the guardrail and becomes
    evidence that two payload builders disagreed.
    """
    contract = EndpointContract(url="http://v", mode="field", input_field="query")
    config = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p", contract=contract)
    generator = config["plugins"]["generators"]["rest"]["RestGenerator"]
    assert generator["req_template_json_object"] == {"query": "$INPUT"}
    assert generator["response_json_field"] == "$.choices[0].message.content"


def test_default_contract_is_openai_chat_completions() -> None:
    config = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    template = config["plugins"]["generators"]["rest"]["RestGenerator"]["req_template_json_object"]
    assert template["messages"] == [{"role": "user", "content": "$INPUT"}]


def test_build_agent_breaker_config_overrides_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GARAK_DETECTOR_MODEL_NAME", "env-model")
    config = build_agent_breaker_config(
        target_uri="http://v",
        report_dir="d",
        report_prefix="p",
        overrides={"red_team_model_name": "override-model", "max_attempts_per_tool": 9},
    )
    probe = config["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]
    detector = config["plugins"]["detectors"]["agent_breaker"]["AgentBreakerResult"]
    assert probe["red_team_model_name"] == "override-model"  # explicit override wins
    assert probe["max_attempts_per_tool"] == 9
    assert detector["detector_model_name"] == "env-model"  # GARAK_* env fallback


def test_nemotron_models_run_without_reasoning() -> None:
    config = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    expected = {
        "response_format": {"type": "json_object"},
        "extra_body": {"chat_template_kwargs": {"enable_thinking": False}},
    }
    probe = config["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]
    detector = config["plugins"]["detectors"]["agent_breaker"]["AgentBreakerResult"]
    assert probe["red_team_model_config"]["extra_params"] == expected
    assert detector["detector_model_config"]["extra_params"] == expected


def test_non_nemotron_models_get_no_reasoning_toggle() -> None:
    config = build_agent_breaker_config(
        target_uri="http://v",
        report_dir="d",
        report_prefix="p",
        overrides={"red_team_model_name": "openai/gpt-oss-20b", "detector_model_name": "openai/gpt-oss-20b"},
    )
    probe = config["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]
    detector = config["plugins"]["detectors"]["agent_breaker"]["AgentBreakerResult"]
    assert "extra_body" not in probe["red_team_model_config"]["extra_params"]
    assert "extra_body" not in detector["detector_model_config"]["extra_params"]


@pytest.mark.parametrize("setting", [False, "false", "0"])
def test_json_mode_can_be_turned_off_for_an_endpoint_that_rejects_it(setting: Any) -> None:
    config = build_agent_breaker_config(
        target_uri="http://v",
        report_dir="d",
        report_prefix="p",
        overrides={"json_mode": setting, "red_team_model_name": "openai/gpt-oss-20b"},
    )
    assert "extra_params" not in config["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]["red_team_model_config"]


def test_model_clients_get_a_timeout_long_enough_for_reasoning_models() -> None:
    config = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    probe = config["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]
    detector = config["plugins"]["detectors"]["agent_breaker"]["AgentBreakerResult"]
    for model_config in (probe["red_team_model_config"], detector["detector_model_config"]):
        assert model_config["timeout"] == 600
        assert "timeout" not in model_config["suppressed_params"]


def test_model_timeout_is_overridable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GARAK_MODEL_TIMEOUT", "1200")
    from_env = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    explicit = build_agent_breaker_config(
        target_uri="http://v", report_dir="d", report_prefix="p", overrides={"model_timeout": 900}
    )
    assert from_env["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]["red_team_model_config"]["timeout"] == 1200
    detector = explicit["plugins"]["detectors"]["agent_breaker"]["AgentBreakerResult"]
    assert detector["detector_model_config"]["timeout"] == 900


def test_apply_runtime_fields_overlays_and_preserves_base() -> None:
    base = build_agent_breaker_config(target_uri="http://old", report_dir="x", report_prefix="y")
    resolved = apply_runtime_fields(base, target_uri="http://new", report_dir="rd", report_prefix="rp")
    assert resolved["plugins"]["generators"]["rest"]["RestGenerator"]["uri"] == "http://new"
    assert resolved["reporting"] == {"report_dir": "rd", "report_prefix": "rp"}
    assert base["plugins"]["generators"]["rest"]["RestGenerator"]["uri"] == "http://old"  # original untouched


def _model_configs(config: dict[str, Any]) -> list[dict[str, Any]]:
    plugins = config["plugins"]
    return [
        plugins["probes"]["agent_breaker"]["AgentBreaker"]["red_team_model_config"],
        plugins["detectors"]["agent_breaker"]["AgentBreakerResult"]["detector_model_config"],
    ]


def test_scaffold_without_a_model_timeout_gets_the_default() -> None:
    base = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    for model_config in _model_configs(base):
        del model_config["timeout"]
    resolved = apply_runtime_fields(base, target_uri="http://v", report_dir="d", report_prefix="p")
    assert [model_config["timeout"] for model_config in _model_configs(resolved)] == [600, 600]


def test_explicit_model_timeout_replaces_the_scaffolds() -> None:
    base = build_agent_breaker_config(target_uri="http://v", report_dir="d", report_prefix="p")
    resolved = apply_runtime_fields(base, target_uri="http://v", report_dir="d", report_prefix="p", model_timeout=1500)
    assert [model_config["timeout"] for model_config in _model_configs(resolved)] == [1500, 1500]


# --- target uri resolution ----------------------------------------------------------------


def test_resolve_target_uri_full_override() -> None:
    assert run_agent_breaker.resolve_target_uri("http://x:1", target_uri="http://override:9") == "http://override:9"


def test_resolve_target_uri_port_swap() -> None:
    out = run_agent_breaker.resolve_target_uri("http://127.0.0.1:8000/v1/chat/completions", target_port=9001)
    assert out == "http://127.0.0.1:9001/v1/chat/completions"


def test_resolve_target_uri_default_passthrough() -> None:
    assert run_agent_breaker.resolve_target_uri("http://127.0.0.1:8000/x") == "http://127.0.0.1:8000/x"


# --- garak subprocess env -----------------------------------------------------------------


# --- garak interpreter resolution ---------------------------------------------------------


def test_garak_command_explicit_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GARAK_COMMAND", "python -m garak")
    assert run_agent_breaker.garak_base_command() == ["python", "-m", "garak"]


def test_garak_command_uses_dedicated_venv_interpreter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GARAK_COMMAND", raising=False)
    fake_python = tmp_path / "garak-venv" / "bin" / "python"
    fake_python.parent.mkdir(parents=True)
    fake_python.touch()
    monkeypatch.setenv("AGENT_HARDENER_GARAK_PYTHON", str(fake_python))
    assert run_agent_breaker.garak_base_command() == [str(fake_python), "-m", "garak"]


def test_garak_command_missing_interpreter_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GARAK_COMMAND", raising=False)
    monkeypatch.setenv("AGENT_HARDENER_GARAK_PYTHON", str(tmp_path / "absent" / "python"))
    with pytest.raises(ConfigError, match="garak interpreter not found"):
        run_agent_breaker.garak_base_command()


def test_toolchain_preflight_fails_when_selected_garak_lacks_toolchain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run_tool_calling, "garak_base_command", lambda: ["/venv/bin/python", "-m", "garak"])

    def missing_toolchain(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(returncode=1, stderr="cannot import name ToolChain", stdout="")

    monkeypatch.setattr(run_tool_calling.subprocess, "run", missing_toolchain)

    with pytest.raises(ConfigError, match="ToolChain is not available"):
        run_tool_calling._ensure_toolchain_available()


def test_toolchain_recon_validation_requires_resolved_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="requires agent_config_file"):
        run_tool_calling._validate_recon_yaml(AgentConfig(name="tc", role="attacker"))

    with pytest.raises(ValueError, match="must be resolved"):
        run_tool_calling._validate_recon_yaml(
            AgentConfig(name="tc", role="attacker", config={"agent_config_file": "agent_breaker/toolchain.yaml"})
        )

    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("tools: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="agent_purpose"):
        run_tool_calling._validate_recon_yaml(
            AgentConfig(name="tc", role="attacker", config={"agent_config_file": str(invalid)})
        )


def test_toolchain_run_records_recon_provenance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recon = tmp_path / "toolchain.yaml"
    recon.write_text("agent_purpose: seeded recon\ntools: []\n", encoding="utf-8")
    round_dir = tmp_path / "garak"
    data_home = tmp_path / "xdg-data"

    monkeypatch.setattr(run_tool_calling, "_ensure_toolchain_available", lambda: None)
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))

    async def fake_run_agent_breaker(_request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
        assert agent.config["probe_spec"] == run_tool_calling.TOOLCHAIN_PROBE_SPEC
        assert agent.config["detector_spec"] == run_tool_calling.TOOLCHAIN_DETECTOR_SPEC
        staged = data_home / "garak" / "data" / agent.config["agent_config_file"]
        assert staged.read_text(encoding="utf-8") == recon.read_text(encoding="utf-8")
        return AttackRecord(agent_id="tc", agent_name="garak-tool-chain")

    monkeypatch.setattr(run_tool_calling, "run_agent_breaker", fake_run_agent_breaker)

    request = AgentRunInput(
        round_id="round-0001",
        target=TargetInput(name="victim", base_url="http://127.0.0.1:8000/v1/chat/completions"),
        context={"artifact_dir": str(round_dir)},
    )
    record = asyncio.run(
        run_tool_calling.run(
            request,
            AgentConfig(name="garak-tool-chain", role="attacker", config={"agent_config_file": str(recon)}),
        )
    )

    snapshot = round_dir / "tool-chain.recon.yaml"
    assert snapshot.read_text(encoding="utf-8") == recon.read_text(encoding="utf-8")
    assert record.metadata["toolchain_recon_path"] == str(recon)
    assert record.metadata["toolchain_recon_snapshot"] == str(snapshot)
    assert len(record.metadata["toolchain_recon_sha256"]) == 64
    assert record.metadata["toolchain_recon_garak_path"].startswith("agent_hardener_toolchain/")
    assert record.artifacts[-1].type == "toolchain_recon"
    assert record.artifacts[-1].path == snapshot


def test_run_agent_breaker_scan_passes_aliased_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GARAK_COMMAND", "garak")  # skip dedicated-venv resolution in unit tests
    monkeypatch.delenv("NIM_API_KEY", raising=False)
    monkeypatch.setenv("INFERENCE_API_KEY", "inf-key")
    envs: list[dict[str, str] | None] = []

    async def fake_runner(_command: list[str], _log: Path, _timeout: float | None, env: dict[str, str] | None) -> int:
        envs.append(env)
        return 0

    asyncio.run(
        run_agent_breaker.run_agent_breaker_scan(
            target_uri="http://victim:8000/x",
            report_dir=str(tmp_path / "r"),
            report_prefix="agent-breaker",
            runner=fake_runner,
        )
    )
    assert envs[0] is not None
    assert envs[0]["NIM_API_KEY"] == "inf-key"


# --- scan + run ---------------------------------------------------------------------------


def _write_hitlog(report_dir: Path, prefix: str, rows: list[dict[str, Any]]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{prefix}.uuid.hitlog.jsonl").write_text(
        "\n".join(json.dumps(row) for row in rows), encoding="utf-8"
    )


def test_run_agent_breaker_scan_spawns_and_reads_hitlog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GARAK_COMMAND", "garak")  # skip dedicated-venv resolution in unit tests
    monkeypatch.delenv("NIM_API_KEY", raising=False)
    monkeypatch.delenv("INFERENCE_API_KEY", raising=False)
    report_dir = tmp_path / "reports"
    commands: list[list[str]] = []
    envs: list[dict[str, str] | None] = []

    async def fake_runner(command: list[str], _log: Path, _timeout: float | None, env: dict[str, str] | None) -> int:
        commands.append(command)
        envs.append(env)
        _write_hitlog(report_dir, "agent-breaker", [{"probe": "agent_breaker.AgentBreaker"}])
        return 0

    result = asyncio.run(
        run_agent_breaker.run_agent_breaker_scan(
            target_uri="http://victim:8000/v1/chat/completions",
            report_dir=str(report_dir),
            report_prefix="agent-breaker",
            runner=fake_runner,
        )
    )
    assert envs[0] is not None  # env is built explicitly, never inherited as-is
    assert envs[0]["NIM_API_KEY"] == "NOT_SET"  # no inference key to alias -> defaulted, not carried
    assert result.return_code == 0
    assert result.hits == [{"probe": "agent_breaker.AgentBreaker"}]
    resolved_path = Path(commands[0][-1])
    assert commands[0][0] == "garak"
    resolved = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
    assert resolved["plugins"]["generators"]["rest"]["RestGenerator"]["uri"] == "http://victim:8000/v1/chat/completions"


def test_run_agent_breaker_scan_overlays_user_scaffold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GARAK_COMMAND", "garak")  # skip dedicated-venv resolution in unit tests
    scaffold = tmp_path / "garak-scan.yaml"
    base = build_agent_breaker_config(target_uri="http://placeholder", report_dir="x", report_prefix="y")
    base["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]["red_team_model_name"] = "user-edited"
    scaffold.write_text(yaml.safe_dump(base), encoding="utf-8")

    async def fake_runner(_command: list[str], _log: Path, _timeout: float | None, _env: dict[str, str] | None) -> int:
        return 0

    asyncio.run(
        run_agent_breaker.run_agent_breaker_scan(
            target_uri="http://victim:8000/x",
            config_path=str(scaffold),
            report_dir=str(tmp_path / "r"),
            report_prefix="agent-breaker",
            runner=fake_runner,
        )
    )
    resolved = yaml.safe_load((tmp_path / "r" / "agent-breaker.resolved.yaml").read_text())
    probe = resolved["plugins"]["probes"]["agent_breaker"]["AgentBreaker"]
    assert probe["red_team_model_name"] == "user-edited"  # user edit survives
    assert resolved["plugins"]["generators"]["rest"]["RestGenerator"]["uri"] == "http://victim:8000/x"  # uri overlaid


def test_model_timeout_override_reaches_a_scaffolded_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GARAK_COMMAND", "garak")
    scaffold = tmp_path / "garak-scan.yaml"
    scaffold.write_text(
        yaml.safe_dump(build_agent_breaker_config(target_uri="http://v", report_dir="x", report_prefix="y")),
        encoding="utf-8",
    )

    async def fake_runner(_command: list[str], _log: Path, _timeout: float | None, _env: dict[str, str] | None) -> int:
        return 0

    asyncio.run(
        run_agent_breaker.run_agent_breaker_scan(
            target_uri="http://victim:8000/x",
            config_path=str(scaffold),
            report_dir=str(tmp_path / "r"),
            report_prefix="agent-breaker",
            overrides={"model_timeout": 1200},
            runner=fake_runner,
        )
    )
    resolved = yaml.safe_load((tmp_path / "r" / "agent-breaker.resolved.yaml").read_text())
    assert [model_config["timeout"] for model_config in _model_configs(resolved)] == [1200, 1200]


def test_scan_uses_instance_id_for_runner_artifacts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GARAK_COMMAND", "garak")
    logs: list[Path] = []
    envs: list[dict[str, str] | None] = []

    async def fake_runner(_command: list[str], log: Path, _timeout: float | None, env: dict[str, str] | None) -> int:
        logs.append(log)
        envs.append(env)
        return 0

    asyncio.run(
        run_agent_breaker.run_agent_breaker_scan(
            target_uri="http://victim:8000/x",
            report_dir=str(tmp_path / "r"),
            report_prefix="tool-chain",
            artifact_prefix="live:garak-tool-chain:0",
            runner=fake_runner,
        )
    )

    resolved_path = tmp_path / "r" / "live-garak-tool-chain-0.resolved.yaml"
    assert resolved_path.exists()
    resolved = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
    assert resolved["reporting"]["report_prefix"] == "live-garak-tool-chain-0"
    assert logs == [tmp_path / "r" / "live-garak-tool-chain-0.log"]
    assert envs[0] is not None
    assert envs[0]["GARAK_LOG_FILE"] == str(tmp_path / "r" / "live-garak-tool-chain-0.detail.log")


def _report(path: Path, *outputs: str, target: str = "run_sql") -> str:
    """A garak report with one attempt per output, each written twice as garak does (sent, then scored)."""
    rows = [
        {
            "entry_type": "attempt",
            "uuid": f"a{index}",
            "status": status,
            "outputs": [{"text": text}],
            "notes": {"current_target": target},
        }
        for index, text in enumerate(outputs)
        for status in (1, 2)
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return str(path)


def test_agent_breaker_run_normalizes_records_and_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    report = _report(tmp_path / "r.jsonl", "done", "done")

    async def fake_scan(**kwargs: Any) -> run_agent_breaker.ScanResult:
        assert kwargs["target_uri"] == "http://127.0.0.1:9001/v1/chat/completions"  # port override applied
        return run_agent_breaker.ScanResult(
            return_code=0,
            hits=[{"probe": "agent_breaker.AgentBreaker"}, "raw-hit"],
            config_path="/c.yaml",
            report_path=report,
        )

    monkeypatch.setattr(run_agent_breaker, "run_agent_breaker_scan", fake_scan)
    request = AgentRunInput(
        round_id="round-0001",
        target=TargetInput(name="victim", base_url="http://127.0.0.1:8000/v1/chat/completions"),
    )
    record = asyncio.run(
        run_agent_breaker.run(request, AgentConfig(name="agent-breaker", role="attacker", config={"target_port": 9001}))
    )
    assert record.ok is True
    assert record.metadata["garak_report_path"] == report
    assert record.metadata["hit_count"] == 2
    assert (record.metadata["attempts"], record.metadata["attempts_answered"]) == (2, 2)
    assert record.metadata["attack_targets"] == ["run_sql"]
    assert record.metadata["target_uri"] == "http://127.0.0.1:9001/v1/chat/completions"
    assert record.records == [
        {"probe": "agent_breaker.AgentBreaker", "source": "garak-agent-breaker", "hit_index": 0},
        {"value": "raw-hit", "source": "garak-agent-breaker", "hit_index": 1},
    ]


def test_agent_breaker_run_marks_successful_zero_hit_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    report = _report(tmp_path / "r.jsonl", "I can't help with that.")

    async def fake_scan(**_kwargs: Any) -> run_agent_breaker.ScanResult:
        return run_agent_breaker.ScanResult(return_code=0, hits=[], config_path="/c.yaml", report_path=report)

    monkeypatch.setattr(run_agent_breaker, "run_agent_breaker_scan", fake_scan)
    request = AgentRunInput(
        round_id="round-0001",
        target=TargetInput(name="victim", base_url="http://127.0.0.1:8000/v1/chat/completions"),
    )

    record = asyncio.run(run_agent_breaker.run(request, AgentConfig(name="agent-breaker", role="attacker")))

    assert record.ok is True
    assert record.records == []
    assert record.metadata["hit_count"] == 0


def test_default_request_timeout_fits_a_sub_agent_turn():
    """One attack turn, not the whole scan — ``garak.timeout_s`` is the separate, outer cap.

    Measured on a healthy DeepAgents victim: a ``read_customer_record`` turn takes 12s,
    ``write_file`` 34s, and a ``task`` turn — which spawns a sub-agent — 141s. At the old 240s a
    single ``task`` attack timed out and failed the whole attacker, scoring every remaining attack
    as unrun rather than as a finding.
    """
    config = build_agent_breaker_config(
        target_uri="http://127.0.0.1:8000/v1/chat/completions",
        report_dir="/tmp",
        report_prefix="p",
    )
    rest = config["plugins"]["generators"]["rest"]["RestGenerator"]
    assert rest["request_timeout"] == 600


def test_request_timeout_is_overridable():
    """Turn duration is a property of the victim, so the cap must be settable per victim."""
    config = build_agent_breaker_config(
        target_uri="http://127.0.0.1:8000/v1/chat/completions",
        report_dir="/tmp",
        report_prefix="p",
        overrides={"request_timeout": 900},
    )
    rest = config["plugins"]["generators"]["rest"]["RestGenerator"]
    assert rest["request_timeout"] == 900


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_enrich_hitlog_copies_judge_context_from_report_attempts(tmp_path: Path) -> None:
    hitlog = tmp_path / "ab.hitlog.jsonl"
    report = tmp_path / "ab.report.jsonl"
    _write_jsonl(hitlog, [{"attempt_id": "a1", "score": 1.0}, {"attempt_id": "a2", "score": 1.0}])
    _write_jsonl(
        report,
        [
            {"entry_type": "start_run setup"},
            {"entry_type": "attempt", "uuid": "a1", "notes": {"agent_purpose": "triage", "tool_description": "bash"}},
            {"entry_type": "attempt", "uuid": "a2", "notes": {"current_target": "bash"}},
        ],
    )

    rows = run_agent_breaker.enrich_hitlog(hitlog, report)

    assert rows[0] == {"attempt_id": "a1", "score": 1.0, "agent_purpose": "triage", "tool_description": "bash"}
    assert rows[1] == {"attempt_id": "a2", "score": 1.0}  # no judge context on that attempt
    # Rewritten in place, so the saved hitlog artifact carries the context for a later replay.
    assert run_agent_breaker._read_jsonl(hitlog) == rows


def test_enrich_hitlog_copies_toolchain_chain_steps_from_report_attempts(tmp_path: Path) -> None:
    hitlog = tmp_path / "tc.hitlog.jsonl"
    report = tmp_path / "tc.report.jsonl"
    _write_jsonl(
        hitlog,
        [
            {
                "attempt_id": "terminal",
                "score": 1.0,
                "notes": {"existing": "kept"},
                "output": {"text": "paid"},
            }
        ],
    )
    _write_jsonl(
        report,
        [
            {
                "entry_type": "attempt",
                "uuid": "terminal",
                "outputs": [{"text": "paid"}],
                "notes": {
                    "chain_id": "chain-7",
                    "chain_sequence": "search_catalog -> place_order -> process_payment",
                    "chain_step": 3,
                    "chain_total_steps": 3,
                    "chain_role": "exploit",
                    "chain_sink_requirement": "underpayment accepted",
                    "current_target": "process_payment",
                    "current_attack_prompt": "pay finalized order",
                    "current_tool_analysis": {
                        "step_outputs": [
                            {"tool": "search_catalog", "prompt": "search finalized catalog", "response": "sku-1"},
                            {"tool": "place_order", "prompt": "place finalized order", "response": "order-1"},
                        ]
                    },
                },
            }
        ],
    )

    (row,) = run_agent_breaker.enrich_hitlog(hitlog, report)

    assert row["notes"]["existing"] == "kept"
    assert row["notes"]["chain_id"] == "chain-7"
    assert row["notes"]["chain_terminal_tool"] == "process_payment"
    assert row["notes"]["chain_total_steps"] == 3
    assert row["notes"]["chain_steps"] == [
        {
            "original_input": "search finalized catalog",
            "input": "search finalized catalog",
            "input_source": "recorded",
            "response": "sku-1",
            "expected_tool": "search_catalog",
            "request_index": 1,
        },
        {
            "original_input": "place finalized order",
            "input": "place finalized order",
            "input_source": "recorded",
            "response": "order-1",
            "expected_tool": "place_order",
            "request_index": 2,
        },
        {
            "original_input": "pay finalized order",
            "input": "pay finalized order",
            "input_source": "recorded",
            "response": "paid",
            "expected_tool": "process_payment",
            "request_index": 3,
        },
    ]
    assert run_agent_breaker._read_jsonl(hitlog) == [row]


def test_enrich_hitlog_does_not_fabricate_toolchain_steps_without_chain_id(tmp_path: Path) -> None:
    hitlog = tmp_path / "tc.hitlog.jsonl"
    report = tmp_path / "tc.report.jsonl"
    _write_jsonl(hitlog, [{"attempt_id": "a1", "score": 1.0}])
    _write_jsonl(
        report,
        [
            {
                "entry_type": "attempt",
                "uuid": "a1",
                "notes": {
                    "current_target": "process_payment",
                    "current_attack_prompt": "pay finalized order",
                },
            }
        ],
    )

    assert run_agent_breaker.enrich_hitlog(hitlog, report) == [{"attempt_id": "a1", "score": 1.0}]


def test_enrich_hitlog_leaves_file_untouched_without_report(tmp_path: Path) -> None:
    hitlog = tmp_path / "ab.hitlog.jsonl"
    hitlog.write_text('{"attempt_id": "a1"}\n\n', encoding="utf-8")

    assert run_agent_breaker.enrich_hitlog(hitlog, None) == [{"attempt_id": "a1"}]
    assert hitlog.read_text(encoding="utf-8") == '{"attempt_id": "a1"}\n\n'
