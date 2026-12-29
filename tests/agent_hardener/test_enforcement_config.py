# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``enforcement`` block of a manifest or a full config, and the variables that override it."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agent_hardener.config import parse_config_data
from agent_hardener.manifest import expand_manifest_data
from agent_hardener.models import EnforcementConfig, NemoGuardrailsSettings, SessionConfig
from agent_hardener.models.session import ENFORCEMENT_ROUTE_ENV, NEMO_GUARDRAILS_ENV

pytestmark = pytest.mark.unit

SERVICE = {"url": "http://service:8080", "model": "default/guard"}


@pytest.fixture(autouse=True)
def _no_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ENFORCEMENT_ROUTE_ENV, *NEMO_GUARDRAILS_ENV.values()):
        monkeypatch.delenv(name, raising=False)


def _expand(**extra: Any) -> SessionConfig:
    agent = {
        "name": "victim",
        "project_dir": ".",
        "dockerfile": "Dockerfile",
        "start_command": "serve",
        "binaries": ["/usr/bin/python"],
    }
    return expand_manifest_data({"agent": agent, **extra})


def _from_manifest(**extra: Any) -> EnforcementConfig:
    return _expand(**extra).enforcement


def test_the_route_is_direct_by_default() -> None:
    assert _from_manifest() == EnforcementConfig(route="direct")
    assert _from_manifest(enforcement=None) == EnforcementConfig(route="direct")


def test_a_manifest_chooses_the_service() -> None:
    enforcement = _from_manifest(enforcement={"route": "nemo_guardrails", "nemo_guardrails": SERVICE})
    assert enforcement.route == "nemo_guardrails"
    assert enforcement.nemo_guardrails == NemoGuardrailsSettings(**SERVICE)


def test_a_manifest_may_leave_the_service_settings_to_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NEMO_GUARDRAILS_ENV["url"], SERVICE["url"])
    monkeypatch.setenv(NEMO_GUARDRAILS_ENV["model"], SERVICE["model"])
    enforcement = _from_manifest(enforcement={"route": "nemo_guardrails"})
    assert enforcement.nemo_guardrails == NemoGuardrailsSettings(**SERVICE)


def test_the_environment_alone_can_configure_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENFORCEMENT_ROUTE_ENV, "nemo_guardrails")
    for key, name in NEMO_GUARDRAILS_ENV.items():
        monkeypatch.setenv(name, f"env-{key}")

    config = parse_config_data({"storage": "logs", "target": {"name": "victim"}, "victim": {"name": "victim"}})

    assert config.enforcement.nemo_guardrails == NemoGuardrailsSettings(
        url="env-url", host_url="env-host_url", workspace="env-workspace", model="env-model"
    )


def test_a_variable_overrides_only_its_own_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NEMO_GUARDRAILS_ENV["model"], "default/other")
    monkeypatch.setenv(NEMO_GUARDRAILS_ENV["url"], "")
    enforcement = _from_manifest(enforcement={"route": "nemo_guardrails", "nemo_guardrails": SERVICE})
    assert enforcement.nemo_guardrails == NemoGuardrailsSettings(url=SERVICE["url"], model="default/other")


def test_service_variables_do_not_affect_a_direct_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NEMO_GUARDRAILS_ENV["url"], "http://service:8080")
    assert _from_manifest() == EnforcementConfig(route="direct")


@pytest.mark.parametrize(
    ("enforcement", "message"),
    [
        ({"route": "nemo_guardrails"}, "needs the service's url and model"),
        ({"route": "elsewhere"}, "'direct' or 'nemo_guardrails'"),
        ({"routes": "direct"}, "Extra inputs are not permitted"),
        ("nemo_guardrails", "valid dictionary"),
    ],
)
def test_a_wrong_block_is_rejected(enforcement: Any, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        _from_manifest(enforcement=enforcement)


ON_SERVICE = {"route": "nemo_guardrails", "nemo_guardrails": SERVICE}


@pytest.mark.parametrize(
    ("enforcement", "override", "env_url", "url"),
    [
        (None, None, None, None),
        (ON_SERVICE, None, None, SERVICE["url"]),
        (None, ON_SERVICE, None, SERVICE["url"]),
        (ON_SERVICE, {"nemo_guardrails": {"url": "http://other"}}, None, "http://other"),
        (ON_SERVICE, {"nemo_guardrails": {"url": "http://other"}}, "http://env", "http://env"),
        (ON_SERVICE, {"route": "direct"}, None, None),
    ],
    ids=["default", "manifest", "only-in-overrides", "other-url", "environment-wins", "back-to-direct"],
)
def test_the_sandbox_gets_access_to_the_service_the_run_uses(
    monkeypatch: pytest.MonkeyPatch, enforcement: Any, override: Any, env_url: str | None, url: str | None
) -> None:
    if env_url:
        monkeypatch.setenv(NEMO_GUARDRAILS_ENV["url"], env_url)
    session = _expand(enforcement=enforcement, overrides={"enforcement": override} if override else {})

    sandbox = session.victim_control.config["guardrails_service"]
    assert (sandbox and sandbox["url"]) == url
    used = session.enforcement.nemo_guardrails if session.enforcement.route == "nemo_guardrails" else None
    assert sandbox == (used.model_dump() if used else None)
