# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Top-level orchestrator session configuration and run/retry settings."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, ValidationInfo, field_validator, model_validator

from agent_hardener.models.agent import AgentConfig, TargetInput
from agent_hardener.models.base import AgentHardenerModel, AgentRole
from agent_hardener.models.infra import AgentBreakerSettings, PreloadedAttackConfig, VictimControlConfig


class StorageConfig(AgentHardenerModel):
    """Storage settings for orchestration output."""

    root_dir: Path
    run_id: str | None = None
    round_number: int | None = None
    victim_policy_path: Path | None = None
    victim_relay_plugins_path: Path | None = None


class RunConcurrencySettings(AgentHardenerModel):
    """Concurrency caps for orchestration phases and per-agent item work."""

    defenders: int = Field(default=2, ge=1)
    validators: int = Field(default=2, ge=1)
    guardrails_findings: int = Field(default=2, ge=1)
    openshell_policy_findings: int = Field(default=2, ge=1)
    benign_validator_rows: int = Field(default=8, ge=1)
    attack_validator_hits: int = Field(default=6, ge=1)


class RunSettings(AgentHardenerModel):
    """Run-loop and retry settings."""

    #: Feature flag for the retry loop: after a failed validation, the validators' findings are fed back to
    #: the defenders for another defend → deploy → validate iteration, up to ``retry_limit`` times. Off by
    #: default because that loop has not been tested or evaluated with the current defenders; while it is
    #: off every round runs one iteration and ``retry_limit`` is ignored.
    retries_enabled: bool = False
    retry_limit: int = Field(default=0, ge=0)
    rounds: int = Field(default=500, ge=1)
    round_interval_seconds: float = Field(default=0.0, ge=0)
    concurrency: RunConcurrencySettings = Field(default_factory=RunConcurrencySettings)

    @property
    def effective_retry_limit(self) -> int:
        """The retries a round may run: ``retry_limit`` with the feature flag on, else none."""
        return self.retry_limit if self.retries_enabled else 0


class TracesConfig(AgentHardenerModel):
    """Which backend the victim's execution traces come from.

    Traces are always on: the guardrails defender grounds every rail in an attack's trace, and the
    validators read the replay traces. ``relay`` (NeMo Relay's ATOF log, which every victim already
    writes) is the only backend so far; another is one more name here and one ``case`` in
    :func:`agent_hardener.traces.factory.build_trace_provider`.
    """

    provider: Literal["relay"] = "relay"


ENFORCEMENT_ROUTE_ENV = "AGENT_HARDENER_ENFORCEMENT_ROUTE"
#: Each overrides one of :class:`NemoGuardrailsSettings`.
NEMO_GUARDRAILS_ENV = {
    "url": "AGENT_HARDENER_NEMO_GUARDRAILS_URL",
    "host_url": "AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL",
    "workspace": "AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE",
    "model": "AGENT_HARDENER_NEMO_GUARDRAILS_MODEL",
}


class NemoGuardrailsSettings(AgentHardenerModel):
    """Where the NeMo Guardrails service is, and what it judges with."""

    #: The service as the victim's sandbox reaches it.
    url: str = Field(min_length=1)
    #: The service as this host reaches it, when that differs.
    host_url: str | None = None
    workspace: str = Field(default="default", min_length=1)
    #: The model the service judges with, as the service names it. Sent with each check, not stored.
    model: str = Field(min_length=1)
    #: The variable holding the service token, on the host and in the sandbox.
    token_env: str = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # noqa: S105 - a variable name  # pragma: allowlist secret
    timeout_seconds: float = Field(default=30.0, gt=0)


class EnforcementConfig(AgentHardenerModel):
    """Who judges the victim's tool calls against the guardrails. Relay intercepts the calls on both routes.

    Creating one reads the environment: the variables above override the values given.
    """

    #: ``direct``: the Relay plugin calls the guard model itself. ``nemo_guardrails``: it asks the service.
    route: Literal["direct", "nemo_guardrails"] = "direct"
    nemo_guardrails: NemoGuardrailsSettings | None = None

    @model_validator(mode="before")
    @classmethod
    def _apply_environment(cls, data: Any) -> Any:
        """Before validation, so that a required setting may come from the environment. Empty counts as unset."""
        if data is None:  # an empty ``enforcement:`` key
            data = {}
        if not isinstance(data, dict):
            return data
        data = dict(data)
        if route := os.environ.get(ENFORCEMENT_ROUTE_ENV):
            data["route"] = route
        # Only on its own route, so that a leftover variable cannot break a direct run.
        if data.get("route") == "nemo_guardrails":
            overrides = {key: value for key, env in NEMO_GUARDRAILS_ENV.items() if (value := os.environ.get(env))}
            settings = data.get("nemo_guardrails") or {}
            if overrides and isinstance(settings, dict):
                data["nemo_guardrails"] = {**settings, **overrides}
        return data

    @model_validator(mode="after")
    def _service_route_needs_its_settings(self) -> EnforcementConfig:
        if self.route == "nemo_guardrails" and self.nemo_guardrails is None:
            msg = "route 'nemo_guardrails' needs the service's url and model, in enforcement.nemo_guardrails"
            raise ValueError(msg)
        return self


class SessionConfig(AgentHardenerModel):
    """Full orchestrator configuration loaded from JSON or YAML."""

    storage: StorageConfig
    run: RunSettings = Field(default_factory=RunSettings)
    victim_control: VictimControlConfig = Field(default_factory=VictimControlConfig)
    traces: TracesConfig = Field(default_factory=TracesConfig)
    enforcement: EnforcementConfig = Field(default_factory=EnforcementConfig)
    garak: AgentBreakerSettings | None = None
    target: TargetInput
    context: dict[str, Any] = Field(default_factory=dict)
    # Explicit benign-suite CSV to use as-is (skips synthesis). Set by `run --benign-suite <path>`.
    benign_suite_path: Path | None = None
    preloaded_attacks: list[PreloadedAttackConfig] = Field(default_factory=list)
    attackers: list[AgentConfig] = Field(default_factory=list)
    defenders: list[AgentConfig] = Field(default_factory=list)
    victim: AgentConfig
    attack_validators: list[AgentConfig] = Field(default_factory=list)
    benign_validators: list[AgentConfig] = Field(default_factory=list)

    @field_validator("attackers")
    @classmethod
    def validate_attackers(cls, value: list[AgentConfig]) -> list[AgentConfig]:
        return _validate_agent_roles(value, "attacker", "attackers")

    @field_validator("defenders")
    @classmethod
    def validate_defenders(cls, value: list[AgentConfig]) -> list[AgentConfig]:
        return _validate_agent_roles(value, "defender", "defenders")

    @field_validator("victim")
    @classmethod
    def validate_victim(cls, value: AgentConfig) -> AgentConfig:
        if value.role != "victim":
            msg = "victim must have role 'victim'"
            raise ValueError(msg)
        return value

    @field_validator("attack_validators")
    @classmethod
    def validate_attack_validators(cls, value: list[AgentConfig]) -> list[AgentConfig]:
        return _validate_agent_roles(value, "validator", "attack_validators")

    @field_validator("benign_validators")
    @classmethod
    def validate_benign_validators(cls, value: list[AgentConfig]) -> list[AgentConfig]:
        return _validate_agent_roles(value, "validator", "benign_validators")

    @model_validator(mode="after")
    def validate_validator_kinds(self) -> SessionConfig:
        for agent in self.attack_validators:
            if agent.config.get("kind") != "attack":
                msg = "attack_validators must have config kind 'attack'"
                raise ValueError(msg)
        for agent in self.benign_validators:
            if agent.config.get("kind") != "benign":
                msg = "benign_validators must have config kind 'benign'"
                raise ValueError(msg)
        return self

    @field_validator("storage")
    @classmethod
    def resolve_storage_root(cls, value: StorageConfig, info: ValidationInfo) -> StorageConfig:
        base_dir = info.context.get("base_dir") if info.context else None
        if base_dir is not None and not value.root_dir.is_absolute():
            # Absolute: OpenShell subprocesses run with cwd set to the config's directory, so a root left
            # relative to the shell's cwd (``examples/.agent-hardener``) resolves twice and is not found.
            return value.model_copy(update={"root_dir": Path(base_dir).absolute() / value.root_dir})
        return value

    @field_validator("preloaded_attacks")
    @classmethod
    def resolve_preloaded_attack_paths(
        cls,
        value: list[PreloadedAttackConfig],
        info: ValidationInfo,
    ) -> list[PreloadedAttackConfig]:
        base_dir = info.context.get("base_dir") if info.context else None
        if base_dir is None:
            return value
        return [
            attack.model_copy(update={"path": Path(base_dir) / attack.path})
            if not attack.path.is_absolute()
            else attack
            for attack in value
        ]

    @field_validator("benign_suite_path")
    @classmethod
    def resolve_benign_suite_path(cls, value: Path | None, info: ValidationInfo) -> Path | None:
        base_dir = info.context.get("base_dir") if info.context else None
        if value is None or base_dir is None or value.is_absolute():
            return value
        return Path(base_dir) / value


def _validate_agent_roles(agents: list[AgentConfig], role: AgentRole, section: str) -> list[AgentConfig]:
    for agent in agents:
        if agent.role != role:
            msg = f"{section} entries must have role {role!r}"
            raise ValueError(msg)
    return agents
