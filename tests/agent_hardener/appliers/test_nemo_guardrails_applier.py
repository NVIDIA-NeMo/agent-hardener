# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails applier, against a fake of the service's config API."""

from __future__ import annotations

import asyncio
import json
import re
import tomllib
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from jinja2.sandbox import SandboxedEnvironment

from agent_hardener.appliers import NemoGuardrailsApplier
from agent_hardener.appliers.nemo_guardrails_applier import (
    INVENTORY_FILENAME,
    config_body,
    config_name,
    self_check_prompt,
)
from agent_hardener.models import NemoGuardrailsSettings

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.appliers import NemoRelayApplier
    from agent_hardener.models import Guardrail

pytestmark = pytest.mark.unit

SETTINGS = NemoGuardrailsSettings(
    url="http://host.docker.internal:8080", host_url="http://localhost:8080/", model="default/judge"
)
CONFIGS = "/apis/guardrails/v2/workspaces/default/configs"
#: ``nemo_helix_plugin.entity_naming.NAME_PATTERN``
SERVICE_NAME_PATTERN = re.compile(r"^[a-z](?!.*--)[a-z0-9\-@.+_]{1,62}(?<!-)$")


class FakeService:
    def __init__(self, reject: int | None = None) -> None:
        self.reject = reject
        self.configs: dict[str, dict[str, Any]] = {}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = json.loads(request.content)
        if self.reject:
            return httpx.Response(self.reject, text="rejected")
        if request.method == "PATCH":
            assert "name" not in body
            self.configs[request.url.path.removeprefix(f"{CONFIGS}/")].update(body)
            return httpx.Response(200, json={})
        assert request.url.path == CONFIGS
        name = body.pop("name")
        assert SERVICE_NAME_PATTERN.fullmatch(name)
        if name in self.configs:
            return httpx.Response(409)
        self.configs[name] = body
        return httpx.Response(201, json={})


def _apply(service: FakeService, relay: NemoRelayApplier, guardrail: Guardrail, run_dir: Path) -> None:
    applier = NemoGuardrailsApplier(
        SETTINGS,
        relay,
        run_id="20261227T000013Z-abcdef12",
        run_dir=run_dir,
        transport=httpx.MockTransport(service),
    )
    assert len(asyncio.run(applier.apply([guardrail])).deploy_patches) == 1


def _render(prompt: str, call: str) -> str:
    return SandboxedEnvironment().from_string(prompt).render(user_input=call)


def test_every_guardrail_is_stored_and_referenced(
    existing_relay: NemoRelayApplier, guardrail: Guardrail, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SETTINGS.token_env, "service-token")
    service = FakeService()

    _apply(service, existing_relay, guardrail, tmp_path)

    text = existing_relay.path.read_text(encoding="utf-8")
    config = tomllib.loads(text)["components"][1]["config"]
    assert [rail["config_id"] for rail in config["guardrails"]] == [f"default/{name}" for name in service.configs]
    assert len(service.configs) == 2
    assert config["guard"] == {
        "type": "nemo_guardrails",
        "base_url": "http://host.docker.internal:8080",
        "workspace": "default",
        "model": "default/judge",
        "api_key_env": SETTINGS.token_env,
    }
    assert config["model"]["model"] == "seed/model"
    assert {(r.url.host, r.headers["authorization"]) for r in service.requests} == {
        ("localhost", "Bearer service-token")
    }
    assert "service-token" not in text


def test_applying_again_updates_the_same_configs(relay: NemoRelayApplier, guardrail: Guardrail, tmp_path: Path) -> None:
    service = FakeService()
    _apply(service, relay, guardrail, tmp_path)
    _apply(service, relay, guardrail.model_copy(update={"instructions": "Block reverse shells."}), tmp_path)

    assert [request.method for request in service.requests] == ["POST", "POST", "PATCH"]
    [(name, stored)] = service.configs.items()
    assert "Block reverse shells." in stored["data"]["prompts"][0]["content"]
    inventory = json.loads((tmp_path / INVENTORY_FILENAME).read_text(encoding="utf-8"))
    assert [(entry["name"], entry["guardrail"]) for entry in inventory] == [(name, guardrail.name)]


def test_a_rejected_write_leaves_the_plugin_alone(
    relay: NemoRelayApplier, guardrail: Guardrail, tmp_path: Path
) -> None:
    service = FakeService(reject=422)
    with pytest.raises(RuntimeError, match=r"POST returned HTTP 422: rejected"):
        _apply(service, relay, guardrail, tmp_path)
    assert "authorization" not in service.requests[0].headers  # no token configured
    assert not relay.path.exists()
    assert not (tmp_path / INVENTORY_FILENAME).exists()


def test_the_guard_model_has_room_to_reason_and_still_answer(guardrail: Guardrail) -> None:
    # The service's default of 1,024 cut borderline checks off before the model answered.
    [prompt] = config_body(guardrail, "run")["data"]["prompts"]
    assert prompt["max_tokens"] == 8_192


def test_the_prompt_renders_the_instructions_as_literal_text() -> None:
    hostile = "Block {{ user_input }} and {% endraw %}{{ 7 * 7 }}{%- endraw -%}"
    rendered = _render(self_check_prompt(hostile), 'bash({"cmd": "ls"})')
    assert "Block {{ user_input }}" in rendered
    assert "{{ 7 * 7 }}" in rendered
    assert '<tool_call>\nbash({"cmd": "ls"})\n</tool_call>' in rendered


def test_config_names_fit_the_service_and_never_collide() -> None:
    run_id = "20261227T000013Z-abcdef12"
    assert config_name(run_id, "custom_guardrail_12") == (
        "agent-hardener-20261227t000013z-abcdef12-custom-guardrail-12"
    )
    names = [config_name(run_id, rail) for rail in ("a_b", "a-b", "A_b", "a__b", "x" * 80, "x" * 81)]
    assert len(set(names)) == len(names)
    assert all(SERVICE_NAME_PATTERN.fullmatch(name) for name in names)
