# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Rendering the run's ``plugins.toml`` from the guardrail set, per route."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent_hardener.apply.appliers import ApplyInput, RelayPluginsApplier
from agent_hardener.apply.guardrail_set import GuardrailSet, GuardrailSpec
from agent_hardener.enforcement import resolve_enforcement
from agent_hardener.relay_plugin.config import PLUGIN_KIND, GuardrailsComponentConfig, judge_credentials

if TYPE_CHECKING:
    from collections.abc import Mapping

    import pytest

RAIL = GuardrailSpec(name="custom_guardrail_1", target_tool="transfer_funds", instructions="Block transfers.")
SERVICE = {
    "route": "nemo_guardrails",
    "nemo_guardrails": {"url": "http://guardrails.svc:8000", "model": "meta/llama-3.1-8b-instruct"},
}


def _request(
    tmp_path: Path,
    block: Mapping[str, Any] | None = None,
    *,
    bindings: dict[str, str] | None = None,
    safety_llm: str | None = "safety/model",
) -> ApplyInput:
    return ApplyInput(
        guardrail_set=GuardrailSet(rails=[RAIL]),
        settings=resolve_enforcement(block, env={}),
        relay_plugins_path=tmp_path / "plugins.toml",
        target_relay_plugins_path=Path("/etc/nemo-relay/plugins.toml"),
        run_id="run-1",
        safety_llm=safety_llm,
        bindings=bindings or {},
    )


def _config(request: ApplyInput) -> dict[str, Any]:
    result = RelayPluginsApplier().apply(request)
    assert result.ok, result.summary
    document = tomllib.loads(request.relay_plugins_path.read_text(encoding="utf-8"))
    config = next(entry for entry in document["components"] if entry["kind"] == PLUGIN_KIND)["config"]
    GuardrailsComponentConfig.model_validate(config)  # the plugin must be able to load it
    return config


def test_the_direct_route_writes_the_llm_judge_and_no_guard_table(tmp_path: Path) -> None:
    request = _request(tmp_path)
    result = RelayPluginsApplier().apply(request)

    (patch,) = result.patches
    assert patch["type"] == "relay_plugins_candidate"
    assert Path(patch["candidate_relay_plugins_path"]).is_absolute()
    assert patch["requires_recreate"] is True
    config = _config(request)
    assert "guard" not in config
    assert config["model"]["model"] == "safety/model"
    assert config["guardrails"] == [
        {
            "name": "custom_guardrail_1",
            "target_tool": "transfer_funds",
            "action": "refusal",
            "threshold": 0.7,
            "system_instructions": "Block transfers.",
        }
    ]


def test_the_service_route_binds_each_rail_and_names_the_service(tmp_path: Path) -> None:
    config = _config(_request(tmp_path, SERVICE, bindings={"custom_guardrail_1": "default/agent-hardener-run-1-1"}))

    assert config["guardrails"][0]["config_id"] == "default/agent-hardener-run-1-1"
    assert config["guard"] == {
        "type": "nemo_guardrails",
        "base_url": "http://guardrails.svc:8000",
        "workspace": "default",
        "model": "meta/llama-3.1-8b-instruct",
        "api_key_env": "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN",
        "timeout_seconds": 30,
        "max_concurrent_checks": 4,
    }
    assert "model" in config  # kept on every route


def test_an_unbound_rail_on_the_service_route_fails_and_writes_nothing(tmp_path: Path) -> None:
    """Without a binding the service would fall back to its default config, which runs no checks."""
    request = _request(tmp_path, SERVICE)
    result = RelayPluginsApplier().apply(request)
    assert not result.ok
    assert "custom_guardrail_1" in result.summary
    assert not request.relay_plugins_path.exists()


def test_the_http_guard_table_leaves_out_unset_keys(tmp_path: Path) -> None:
    config = _config(_request(tmp_path, {"guard": {"type": "http", "base_url": "http://guard:9000/judge"}}))
    assert config["guard"] == {"type": "http", "base_url": "http://guard:9000/judge"}


def test_other_components_and_a_hand_edited_judge_survive(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text(
        'version = 1\n[[components]]\nkind = "other.plugin"\n[components.config]\nkey = "kept"\n'
        f'[[components]]\nkind = "{PLUGIN_KIND}"\n[components.config.model]\nprovider = "nvidia"\n'
        'model = "hand/edited"\napi_key_env = "MY_KEY"\n',
        encoding="utf-8",
    )
    config = _config(_request(tmp_path))
    document = tomllib.loads(plugins.read_text(encoding="utf-8"))
    assert document["components"][0] == {"kind": "other.plugin", "config": {"key": "kept"}}
    assert config["model"]["model"] == "hand/edited"


def test_an_explicit_guard_model_wins_over_the_file_and_safety_llm(tmp_path: Path) -> None:
    block = {"guard": {"type": "llm", "model": "explicit/model", "base_url": "http://judge/v1", "api_key_env": "K"}}
    model = _config(_request(tmp_path, block))["model"]
    assert (model["model"], model["base_url"], model["api_key_env"]) == ("explicit/model", "http://judge/v1", "K")


def test_the_api_key_is_never_written_only_its_env_var_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """This file is uploaded into the victim image and rendered in run reports."""
    monkeypatch.delenv("AGENT_HARDENER_SAFETY_API_KEY", raising=False)
    monkeypatch.delenv("INFERENCE_API_KEY", raising=False)
    model = _config(_request(tmp_path))["model"]
    assert model["api_key_env"] == "INFERENCE_API_KEY"
    assert "api_key" not in model
    assert judge_credentials() == {}


def test_the_judge_uses_its_own_endpoint_and_key_when_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A safety endpoint must win over the analysis one, and the judge must read the matching key."""
    monkeypatch.setenv("AGENT_HARDENER_BASE_URL", "https://analysis.example/v1")
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_BASE_URL", "http://10.0.0.5:8000/v1")
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_API_KEY", "safety-key")
    monkeypatch.setenv("INFERENCE_API_KEY", "analysis-key")
    request = _request(tmp_path)

    model = _config(request)["model"]

    text = request.relay_plugins_path.read_text(encoding="utf-8")
    assert model["base_url"] == "http://10.0.0.5:8000/v1"
    assert model["api_key_env"] == "AGENT_HARDENER_SAFETY_API_KEY"
    assert "safety-key" not in text
    assert "analysis-key" not in text
    assert judge_credentials() == {"AGENT_HARDENER_SAFETY_API_KEY": "safety-key"}


def test_the_judge_inherits_analysis_endpoint_and_key_under_a_dedicated_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no safety key, the judge reads the analysis key, never the victim's own INFERENCE_API_KEY."""
    monkeypatch.delenv("AGENT_HARDENER_SAFETY_BASE_URL", raising=False)
    monkeypatch.delenv("AGENT_HARDENER_SAFETY_API_KEY", raising=False)
    monkeypatch.setenv("AGENT_HARDENER_BASE_URL", "https://analysis.example/v1")
    monkeypatch.setenv("INFERENCE_API_KEY", "analysis-key")
    request = _request(tmp_path)

    model = _config(request)["model"]

    assert model["base_url"] == "https://analysis.example/v1"
    assert model["api_key_env"] == "AGENT_HARDENER_SAFETY_API_KEY"
    assert judge_credentials() == {"AGENT_HARDENER_SAFETY_API_KEY": "analysis-key"}
    assert "analysis-key" not in request.relay_plugins_path.read_text(encoding="utf-8")
