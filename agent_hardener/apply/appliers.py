# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The applier contract, and the applier that renders NeMo Relay's ``plugins.toml``.

An applier writes the guardrail set to one destination. Judge-backend appliers run first and store the
guard somewhere (the NeMo Guardrails service); enforcement appliers run after them and configure the
interception (Relay's plugin file), using the bindings the earlier ones left: ``{rail name: stored guard
ref}``. A new destination is one new applier in
:data:`agent_hardener.apply.registry.APPLIERS`.

Every applier is idempotent: running it again on the same set gives the same result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any, Protocol

import tomli_w

from agent_hardener.enforcement import guard_model
from agent_hardener.relay_plugin.config import (
    PLUGIN_KIND,
    GuardrailsComponentConfig,
    JudgeModel,
    judge_api_key_env,
    judge_endpoint,
    read_plugins_document,
)

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.apply.guardrail_set import GuardrailSet
    from agent_hardener.models.enforcement import EnforcementSettings


class ApplierOrder(IntEnum):
    """When an applier runs: every judge backend before any enforcement point."""

    JUDGE_BACKEND = 10
    ENFORCEMENT = 20


@dataclass(frozen=True, slots=True)
class ApplyInput:
    """What every applier is given."""

    guardrail_set: GuardrailSet
    settings: EnforcementSettings
    #: The run's active-state plugins file: rendered here, and deployed from here.
    relay_plugins_path: Path
    #: Where the plugins file is uploaded in the victim.
    target_relay_plugins_path: Path
    #: The run id, which names anything an applier stores outside the run.
    run_id: str
    #: The guardrails defender's ``safety_llm``, the default guard model.
    safety_llm: str | None = None
    #: The bindings the appliers before this one left: rail name -> stored guard ref.
    bindings: dict[str, str] = field(default_factory=dict)
    #: The run directory, where an applier that stores guards outside the run keeps its inventory.
    run_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class ApplierResult:
    """What one applier did."""

    applier: str
    ok: bool
    #: One line saying what it wrote, or why it failed.
    summary: str
    #: Patches for the deploy stage, in the shape it already reads.
    patches: list[dict[str, Any]] = field(default_factory=list)
    #: New bindings, for the appliers after this one.
    bindings: dict[str, str] = field(default_factory=dict)
    #: Anything the applier wants kept in the round's apply artifact.
    details: dict[str, Any] = field(default_factory=dict)


class Applier(Protocol):
    """Writes the guardrail set to one destination."""

    name: str
    order: ApplierOrder

    def enabled(self, settings: EnforcementSettings) -> bool:
        """Whether this applier runs for the run's enforcement settings."""

    def apply(self, request: ApplyInput) -> ApplierResult:
        """Write the set; never raise for an expected failure, return ``ok=False`` with the reason."""


class RelayPluginsApplier:
    """Renders the run's ``plugins.toml`` from the guardrail set, the guard, the route and the bindings.

    The ``model`` table is written on every route, so it always names the judge model; the ``guard``
    table is added only for the HTTP guard and the NeMo Guardrails service, and each rail carries its
    service ``config_id`` only on the service route. A direct-route file comes out exactly as the
    defender wrote it before the Apply stage existed, so readers of the file keep working.
    """

    name = "relay_plugins"
    order = ApplierOrder.ENFORCEMENT

    def enabled(self, settings: EnforcementSettings) -> bool:
        del settings
        return True  # Relay is the only enforcement point on every route

    def apply(self, request: ApplyInput) -> ApplierResult:
        try:
            rendered = render_relay_plugins(request)
        except ValueError as error:
            return ApplierResult(self.name, ok=False, summary=f"could not render plugins.toml: {error}")
        request.relay_plugins_path.parent.mkdir(parents=True, exist_ok=True)
        request.relay_plugins_path.write_text(rendered, encoding="utf-8")
        patch = {
            "type": "relay_plugins_candidate",
            # Absolute: the deploy stage hands this to `openshell sandbox upload`, which runs with the
            # victim project's cwd, not this process's.
            "candidate_relay_plugins_path": str(request.relay_plugins_path.resolve()),
            "target_relay_plugins_path": str(request.target_relay_plugins_path),
            "requires_recreate": True,
            "changed": True,
        }
        rails = len(request.guardrail_set.rails)
        return ApplierResult(
            self.name,
            ok=True,
            summary=f"rendered {rails} guardrail(s) for the {request.settings.route} route",
            patches=[patch],
            details={"relay_plugins_path": str(request.relay_plugins_path), "route": request.settings.route},
        )


def render_relay_plugins(request: ApplyInput) -> str:
    """The plugins file for the set: the run's current file with the guardrail component replaced.

    Other components in the file are kept as they are. Raises :class:`ValueError` when a rail the
    service route needs a binding for has none, or the result does not validate.
    """
    document = read_plugins_document(request.relay_plugins_path)
    component = _guardrail_component(document)
    current = component.get("config")
    existing: dict[str, Any] = current if isinstance(current, dict) else {}
    config: dict[str, Any] = {
        "model": judge_model_table(request.settings, request.safety_llm, existing.get("model")),
        "guardrails": [_rail_entry(rail, request) for rail in request.guardrail_set.rails],
        "blocked_message": request.guardrail_set.blocked_message,
    }
    if guard := _guard_table(request.settings):
        config["guard"] = guard
    GuardrailsComponentConfig.model_validate(config)
    component["config"] = config
    return tomli_w.dumps(document)


def _guardrail_component(document: dict[str, Any]) -> dict[str, Any]:
    components = document.setdefault("components", [])
    for entry in components:
        if isinstance(entry, dict) and entry.get("kind") == PLUGIN_KIND:
            return entry
    fresh: dict[str, Any] = {"kind": PLUGIN_KIND, "enabled": True, "config": {}}
    components.append(fresh)
    return fresh


def planned_judge(relay_plugins: Path | None, settings: EnforcementSettings, safety_llm: str | None) -> JudgeModel:
    """The LLM judge the victim will call, as the Apply stage will write it: what preflight probes."""
    component = _guardrail_component(read_plugins_document(relay_plugins))
    config = component.get("config")
    existing = config.get("model") if isinstance(config, dict) else None
    return JudgeModel.model_validate(judge_model_table(settings, safety_llm, existing))


def judge_model_table(settings: EnforcementSettings, safety_llm: str | None, existing: Any) -> dict[str, Any]:
    """The ``model`` table: an explicit ``enforcement.guard`` wins, else the file's own, else ``safety_llm``.

    Keeping the file's own table when nothing overrides it is what the defender did before the Apply
    stage: an operator's hand-edited judge survives the run.
    """
    guard = settings.guard
    explicit = guard.type == "llm" and (guard.model or guard.base_url or guard.api_key_env)
    if isinstance(existing, dict) and existing.get("model") and not explicit:
        return dict(existing)
    llm = guard if guard.type == "llm" else None
    # Only the variable name of the key is written: this file is uploaded into the victim image.
    return {
        "provider": "nvidia",
        "api_key_env": (llm.api_key_env if llm else None) or judge_api_key_env(),
        "model": guard_model(settings, safety_llm),
        # The sandbox allow-list and the judge both read judge_endpoint(), so they cannot disagree.
        "base_url": (llm.base_url if llm else None) or judge_endpoint(),
    }


def _rail_entry(rail: Any, request: ApplyInput) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": rail.name,
        "target_tool": rail.target_tool,
        "action": rail.action,
        "threshold": rail.threshold,
        "system_instructions": rail.instructions,
    }
    if rail.attack_id:
        entry["attack_id"] = rail.attack_id
    if request.settings.route == "nemo_guardrails":
        config_id = request.bindings.get(rail.name)
        if not config_id:
            msg = f"guardrail {rail.name} has no NeMo Guardrails config binding"
            raise ValueError(msg)
        entry["config_id"] = config_id
    return entry


def _guard_table(settings: EnforcementSettings) -> dict[str, Any] | None:
    """The ``guard`` table, or ``None`` for the plugin's own LLM judge. TOML has no null, so unset keys are left out."""
    if settings.route == "nemo_guardrails":
        service = settings.nemo_guardrails
        return {
            "type": "nemo_guardrails",
            "base_url": service.url,
            "workspace": service.workspace,
            "model": service.model,
            "api_key_env": service.token_env,
            "timeout_seconds": service.timeout_seconds,
            "max_concurrent_checks": service.max_concurrent_checks,
        }
    if settings.guard.type == "http":
        table = {"type": "http", "base_url": settings.guard.base_url, "api_key_env": settings.guard.api_key_env}
        return {key: value for key, value in table.items() if value is not None}
    return None
