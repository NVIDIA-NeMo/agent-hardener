# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``enforcement:`` block: manifest values, env overrides, and what each route requires."""

from __future__ import annotations

import pytest

from agent_hardener.enforcement import (
    EnforcementConfigError,
    guard_credentials,
    guard_egress,
    guard_model,
    resolve_enforcement,
)
from agent_hardener.manifest import AgentManifest, expand
from agent_hardener.models import EnforcementSettings
from agent_hardener.tools.openshell import openshell_config

pytestmark = pytest.mark.unit

SERVICE_BLOCK = {
    "route": "nemo_guardrails",
    "nemo_guardrails": {"url": "http://guardrails:8000", "model": "default/judge"},
}

MANIFEST = {
    "agent": {
        "name": "finance",
        "project_dir": ".",
        "dockerfile": "Dockerfile",
        "start_command": "python -m finance.serve",
        "binaries": ["/app/.venv/bin/**"],
    }
}


def test_defaults_to_the_direct_route_with_an_llm_guard() -> None:
    settings = resolve_enforcement(None, env={})

    assert settings.route == "direct"
    assert settings.guard.type == "llm"
    assert settings.nemo_guardrails.cleanup == "keep"


def test_env_overrides_every_manifest_setting() -> None:
    env = {
        "AGENT_HARDENER_ENFORCEMENT_ROUTE": "nemo_guardrails",
        "AGENT_HARDENER_NEMO_GUARDRAILS_URL": "http://svc.cluster.local:8000",
        "AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL": "https://guardrails.example",
        "AGENT_HARDENER_NEMO_GUARDRAILS_ALLOWED_IPS": "10.96.0.0/12, 10.0.0.5",
        "AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE": "team",
        "AGENT_HARDENER_NEMO_GUARDRAILS_MODEL": "team/judge",
        "AGENT_HARDENER_NEMO_GUARDRAILS_CLEANUP": "on_run_end",
    }

    settings = resolve_enforcement({"route": "direct", "nemo_guardrails": {"url": "http://old"}}, env=env)

    service = settings.nemo_guardrails
    assert settings.route == "nemo_guardrails"
    assert service.url == "http://svc.cluster.local:8000"
    assert service.effective_host_url == "https://guardrails.example"
    assert service.allowed_ips == ["10.96.0.0/12", "10.0.0.5"]
    assert (service.workspace, service.model, service.cleanup) == ("team", "team/judge", "on_run_end")


def test_host_url_defaults_to_the_sandbox_url() -> None:
    assert resolve_enforcement(SERVICE_BLOCK, env={}).nemo_guardrails.effective_host_url == "http://guardrails:8000"


@pytest.mark.parametrize("missing", ["url", "model"])
def test_the_service_route_requires_its_url_and_model(missing: str) -> None:
    block = {"route": "nemo_guardrails", "nemo_guardrails": dict(SERVICE_BLOCK["nemo_guardrails"])}
    del block["nemo_guardrails"][missing]

    with pytest.raises(EnforcementConfigError, match=rf"nemo_guardrails\.{missing}"):
        resolve_enforcement(block, env={})


def test_the_service_route_rejects_an_http_guard() -> None:
    with pytest.raises(EnforcementConfigError, match=r"guard\.type"):
        resolve_enforcement({**SERVICE_BLOCK, "guard": {"type": "http", "base_url": "http://g"}}, env={})


def test_an_http_guard_needs_its_url() -> None:
    with pytest.raises(EnforcementConfigError, match="base_url"):
        resolve_enforcement({"guard": {"type": "http"}}, env={})


def test_an_unknown_route_is_reported() -> None:
    with pytest.raises(EnforcementConfigError, match="invalid enforcement settings"):
        resolve_enforcement(None, env={"AGENT_HARDENER_ENFORCEMENT_ROUTE": "sideways"})


def test_resolves_from_a_validated_block() -> None:
    assert resolve_enforcement(EnforcementSettings.model_validate(SERVICE_BLOCK), env={}).route == "nemo_guardrails"


def test_guard_model_prefers_the_block_then_safety_llm_then_the_analysis_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENT_HARDENER_MODEL", "analysis/model")

    assert guard_model(EnforcementSettings.model_validate({"guard": {"model": "a/judge"}}), "b/safety") == "a/judge"
    assert guard_model(EnforcementSettings(), "b/safety") == "b/safety"
    assert guard_model(EnforcementSettings(), None) == "analysis/model"


def test_the_manifest_block_reaches_the_session_and_the_sandbox_config() -> None:
    session = expand(AgentManifest.model_validate({**MANIFEST, "enforcement": SERVICE_BLOCK}))

    assert session.enforcement.route == "nemo_guardrails"
    assert openshell_config(session.victim_control).enforcement == SERVICE_BLOCK


def test_a_manifest_without_the_block_leaves_the_sandbox_config_alone() -> None:
    session = expand(AgentManifest.model_validate(MANIFEST))

    assert session.enforcement.route == "direct"
    assert "enforcement" not in session.victim_control.config
    assert openshell_config(session.victim_control).enforcement == {}


def test_the_sandbox_gets_the_service_token_and_only_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_API_KEY", "judge-key")
    settings = resolve_enforcement(SERVICE_BLOCK, env={})

    assert guard_credentials(settings, env={"AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN": "tok"}) == {
        "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN": "tok"
    }
    with pytest.raises(EnforcementConfigError, match="AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"):
        guard_credentials(settings, env={})


def test_an_http_guard_gets_its_own_key_and_the_llm_guard_the_safety_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_API_KEY", "judge-key")
    http = resolve_enforcement({"guard": {"type": "http", "base_url": "http://g:9000", "api_key_env": "G_KEY"}}, env={})

    assert guard_credentials(http, env={"G_KEY": "g"}) == {"G_KEY": "g"}
    assert guard_credentials(http, env={}) == {}
    assert guard_credentials(resolve_enforcement(None, env={})) == {"AGENT_HARDENER_SAFETY_API_KEY": "judge-key"}


def test_the_sandbox_is_opened_to_the_guard_the_plugin_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_BASE_URL", "http://judge:8000/v1")
    http = {"guard": {"type": "http", "base_url": "http://g:9000/judge"}}

    assert guard_egress(resolve_enforcement(None, env={})) == (["http://judge:8000/v1"], [])
    assert guard_egress(resolve_enforcement(http, env={})) == (["http://g:9000/judge"], [])
    assert guard_egress(resolve_enforcement(SERVICE_BLOCK, env={})) == (["http://guardrails:8000"], [])


def test_a_service_on_a_private_address_is_opened_with_its_allowed_ips() -> None:
    block = {
        "route": "nemo_guardrails",
        "nemo_guardrails": {"url": "http://10.96.4.2", "model": "m", "allowed_ips": ["10.96.0.0/12"]},
    }

    urls, (endpoint,) = guard_egress(resolve_enforcement(block, env={}))

    assert urls == []
    assert (endpoint.host, endpoint.port, endpoint.allowed_ips) == ("10.96.4.2", 80, ["10.96.0.0/12"])
