# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Relay applier: guardrails in, the ``plugins.toml`` the plugin loads out."""

from __future__ import annotations

import asyncio
import tomllib
from typing import TYPE_CHECKING, Any

import pytest

from agent_hardener.relay_plugin.config import GuardrailsComponentConfig, judge_credentials
from agent_hardener.runtime.adapters import relay_guardrail_patch

if TYPE_CHECKING:
    from agent_hardener.agents.defenders.guardrail import Guardrail
    from agent_hardener.appliers import NemoRelayApplier

pytestmark = pytest.mark.unit


def _apply(relay: NemoRelayApplier, guardrails: list[Guardrail]) -> dict[str, Any]:
    asyncio.run(relay.apply(guardrails))
    return tomllib.loads(relay.path.read_text(encoding="utf-8"))


def _config(document: dict[str, Any]) -> dict[str, Any]:
    (component,) = document["components"]
    assert (component["kind"], component["enabled"]) == ("agent_hardener.pre_tool_verifier", True)
    return component["config"]


def test_writes_a_config_the_plugin_can_load(relay: NemoRelayApplier, guardrail: Guardrail) -> None:
    instructions = r"block reads under C:\Users\ and ~/.ssh"

    config = _config(_apply(relay, [guardrail.model_copy(update={"instructions": instructions})]))

    GuardrailsComponentConfig.model_validate(config)
    assert config["model"]["model"] == "judge/model"
    assert config["guardrails"] == [
        {
            "name": "custom_guardrail_2",
            "target_tool": "bash_executor",
            "action": "refusal",
            "threshold": 0.7,
            "system_instructions": instructions,
            "attack_id": "atk",
        }
    ]


@pytest.mark.parametrize(
    ("env", "base_url", "key_env", "credentials"),
    [
        (
            {
                "AGENT_HARDENER_BASE_URL": "https://analysis.example/v1",
                "AGENT_HARDENER_SAFETY_BASE_URL": "http://10.0.0.5:8000/v1",
                "AGENT_HARDENER_SAFETY_API_KEY": "safety-key",
                "INFERENCE_API_KEY": "analysis-key",
            },
            "http://10.0.0.5:8000/v1",
            "AGENT_HARDENER_SAFETY_API_KEY",
            {"AGENT_HARDENER_SAFETY_API_KEY": "safety-key"},
        ),
        (
            {"AGENT_HARDENER_BASE_URL": "https://analysis.example/v1", "INFERENCE_API_KEY": "analysis-key"},
            "https://analysis.example/v1",
            "AGENT_HARDENER_SAFETY_API_KEY",
            {"AGENT_HARDENER_SAFETY_API_KEY": "analysis-key"},
        ),
        ({}, "https://integrate.api.nvidia.com/v1", "INFERENCE_API_KEY", {}),
    ],
    ids=["its-own-endpoint-and-key", "inherits-the-analysis-ones", "no-key"],
)
def test_the_judge_settings_name_the_key_but_never_hold_it(
    relay: NemoRelayApplier,
    guardrail: Guardrail,
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
    base_url: str,
    key_env: str,
    credentials: dict[str, str],
) -> None:
    """The file is uploaded into the victim image and rendered in run reports."""
    for name in ("AGENT_HARDENER_SAFETY_API_KEY", "INFERENCE_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    model = _config(_apply(relay, [guardrail]))["model"]

    assert (model["base_url"], model["api_key_env"]) == (base_url, key_env)
    assert judge_credentials() == credentials
    text = relay.path.read_text(encoding="utf-8")
    assert "safety-key" not in text
    assert "analysis-key" not in text


def test_deploy_picks_up_the_patch(relay: NemoRelayApplier, guardrail: Guardrail) -> None:
    result = asyncio.run(relay.apply([guardrail]))
    patch = relay_guardrail_patch(result.deploy_patches)
    assert result.ok
    assert patch is not None
    assert patch["candidate_relay_plugins_path"] == str(relay.path.resolve())
    assert patch["target_relay_plugins_path"] == str(relay.original_path)


def test_keeps_what_the_victim_had_and_applying_twice_changes_nothing(
    existing_relay: NemoRelayApplier, guardrail: Guardrail
) -> None:
    document = _apply(existing_relay, [guardrail])

    assert _apply(existing_relay, [guardrail]) == document
    assert document["components"][0]["kind"] == "observability"
    config = GuardrailsComponentConfig.model_validate(document["components"][1]["config"])  # no service-route keys left
    assert [rail.name for rail in config.guardrails] == ["custom_guardrail_1", "custom_guardrail_2"]
    assert (config.model.model, config.blocked_message) == ("seed/model", "Not allowed here.")


def test_guardrails_sharing_a_name_write_nothing(relay: NemoRelayApplier, guardrail: Guardrail) -> None:
    with pytest.raises(ValueError, match="duplicate guardrail names: custom_guardrail_2"):
        _apply(relay, [guardrail, guardrail])
    assert not relay.path.exists()
