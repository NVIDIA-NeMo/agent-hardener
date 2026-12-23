# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Storing each guardrail as a NeMo Guardrails service config, against a fake service."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import jinja2

from agent_hardener.apply.appliers import ApplyInput
from agent_hardener.apply.guardrail_set import GuardrailSet, GuardrailSpec
from agent_hardener.apply.nemo_guardrails import (
    NemoGuardrailsApplier,
    NemoGuardrailsClient,
    config_name,
    read_inventory,
    self_check_prompt,
)
from agent_hardener.apply.registry import APPLIERS
from agent_hardener.enforcement import resolve_enforcement

if TYPE_CHECKING:
    import pytest

SERVICE = {
    "route": "nemo_guardrails",
    "nemo_guardrails": {
        "url": "http://guardrails.svc:8000",
        "host_url": "http://localhost:8000",
        "model": "m",
        "workspace": "team",
    },
}
CONFIGS = "http://localhost:8000/apis/guardrails/v2/workspaces/team/configs"


class _Service:
    """Configs by name; ``fail`` maps a (method, name) to the status it answers with."""

    def __init__(self, fail: dict[tuple[str, str], list[int]] | None = None) -> None:
        self.configs: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.auth: list[str | None] = []
        self.fail = fail or {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = str(request.url)
        name = path.removeprefix(CONFIGS).strip("/")
        body = json.loads(request.content) if request.content else None
        name = name or (body or {}).get("name", "")
        self.calls.append((request.method, name))
        self.auth.append(request.headers.get("Authorization"))
        if statuses := self.fail.get((request.method, name)):
            return httpx.Response(statuses.pop(0))
        exists = name in self.configs
        if request.method == "POST":
            if not exists:
                self.configs[name] = body
            return httpx.Response(409) if exists else httpx.Response(201, json=body)
        if not exists:
            return httpx.Response(404)
        if request.method == "DELETE":
            del self.configs[name]
            return httpx.Response(204)
        if request.method == "PATCH":
            self.configs[name] = body
        return httpx.Response(200, json=self.configs[name])


def _rail(name: str = "custom_guardrail_1", instructions: str = "Block transfers to new payees.") -> GuardrailSpec:
    return GuardrailSpec(name=name, target_tool="transfer_funds", instructions=instructions, threshold=0.8)


def _request(tmp_path: Path, rails: list[GuardrailSpec], block: dict[str, Any] | None = None) -> ApplyInput:
    return ApplyInput(
        guardrail_set=GuardrailSet(rails=rails),
        settings=resolve_enforcement(block or SERVICE, env={}),
        relay_plugins_path=tmp_path / "plugins.toml",
        target_relay_plugins_path=Path("/etc/nemo-relay/plugins.toml"),
        run_id="Run_7f3a",
        run_dir=tmp_path / "run",
    )


def _apply(service: _Service, request: ApplyInput) -> Any:
    return NemoGuardrailsApplier(transport=httpx.MockTransport(service), sleep=lambda _s: None).apply(request)


def test_each_rail_is_stored_bound_and_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN", "tok")
    service = _Service()
    request = _request(tmp_path, [_rail(), _rail("custom_guardrail_2")])

    result = _apply(service, request)

    assert result.ok, result.summary
    assert result.bindings == {
        "custom_guardrail_1": "team/agent-hardener-run-7f3a-custom-guardrail-1",
        "custom_guardrail_2": "team/agent-hardener-run-7f3a-custom-guardrail-2",
    }
    stored = service.configs["agent-hardener-run-7f3a-custom-guardrail-1"]
    assert "Run_7f3a" in stored["description"]
    assert stored["data"]["rails"] == {"input": {"flows": ["self check input"]}}
    assert "model" not in json.dumps(stored["data"])  # the plugin sends the model with every check
    assert set(service.auth) == {"Bearer tok"}
    inventory = read_inventory(tmp_path / "run")
    assert [(e["workspace"], e["name"], e["rail"]) for e in inventory] == [
        ("team", "agent-hardener-run-7f3a-custom-guardrail-1", "custom_guardrail_1"),
        ("team", "agent-hardener-run-7f3a-custom-guardrail-2", "custom_guardrail_2"),
    ]


def test_a_rerun_updates_the_same_config_and_does_not_duplicate_it(tmp_path: Path) -> None:
    service = _Service()
    _apply(service, _request(tmp_path, [_rail()]))

    result = _apply(service, _request(tmp_path, [_rail(instructions="Block every transfer.")]))

    assert result.ok
    assert service.calls[-2:] == [
        ("POST", "agent-hardener-run-7f3a-custom-guardrail-1"),
        ("PATCH", "agent-hardener-run-7f3a-custom-guardrail-1"),
    ]
    assert len(service.configs) == 1
    assert "Block every transfer." in json.dumps(service.configs["agent-hardener-run-7f3a-custom-guardrail-1"])
    assert len(read_inventory(tmp_path / "run")) == 1


def test_a_refused_write_fails_with_the_bindings_made_so_far(tmp_path: Path) -> None:
    name = "agent-hardener-run-7f3a-custom-guardrail-2"
    service = _Service(fail={("POST", name): [403]})

    result = _apply(service, _request(tmp_path, [_rail(), _rail("custom_guardrail_2")]))

    assert not result.ok
    assert "custom_guardrail_2" in result.summary
    assert "403" in result.summary
    assert list(result.bindings) == ["custom_guardrail_1"]


def test_a_busy_service_is_retried(tmp_path: Path) -> None:
    service = _Service(fail={("POST", "agent-hardener-run-7f3a-custom-guardrail-1"): [503, 429]})
    assert _apply(service, _request(tmp_path, [_rail()])).ok


def test_an_unreachable_service_fails(tmp_path: Path) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    result = NemoGuardrailsApplier(transport=httpx.MockTransport(down), sleep=lambda _s: None).apply(
        _request(tmp_path, [_rail()])
    )
    assert not result.ok
    assert "refused" in result.summary


def test_only_the_service_route_enables_it_and_it_runs_before_relay() -> None:
    applier = NemoGuardrailsApplier()
    assert applier.enabled(resolve_enforcement(SERVICE, env={}))
    assert not applier.enabled(resolve_enforcement(None, env={}))
    assert [a.name for a in sorted(APPLIERS, key=lambda a: a.order)] == ["nemo_guardrails", "relay_plugins"]


def test_delete_counts_a_missing_config_as_gone() -> None:
    service = _Service()
    settings = resolve_enforcement(SERVICE, env={}).nemo_guardrails
    client = NemoGuardrailsClient(settings, transport=httpx.MockTransport(service))
    client.put_config("c", {"name": "c"})
    assert client.get_config("c") == {"name": "c"}
    assert client.delete_config("c") is True
    assert client.delete_config("c") is False


def test_config_names_are_safe_for_the_service() -> None:
    assert config_name("Run 7f3a/x", "custom_guardrail_3") == "agent-hardener-run-7f3a-x-custom-guardrail-3"


def test_the_prompt_renders_the_call_and_never_the_instructions_as_a_template() -> None:
    """The service renders this prompt with Jinja; instructions must reach the model verbatim."""
    instructions = "Block {{ secrets }} and {% endraw %}{{ user_input }} tricks."
    prompt = self_check_prompt(_rail(instructions=instructions))

    rendered = jinja2.Template(prompt).render(user_input='transfer_funds({"to": "x"})')

    assert 'transfer_funds({"to": "x"})' in rendered
    assert "Block {{ secrets }} and { % endraw %}{{ user_input }} tricks." in rendered
    assert "at least 80% confident" in rendered
    assert rendered.rstrip().endswith("Answer:")
