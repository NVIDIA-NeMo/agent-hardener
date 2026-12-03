# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Top-level orchestrator session configuration and run/retry settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, ValidationInfo, field_validator, model_validator

from agent_hardener.models.agent import AgentConfig, TargetInput
from agent_hardener.models.base import AgentHardenerModel, AgentRole
from agent_hardener.models.infra import GarakSettings, GroundTruthConfig, PreloadedAttackConfig, VictimControlConfig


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


class SessionConfig(AgentHardenerModel):
    """Full orchestrator configuration loaded from JSON or YAML."""

    storage: StorageConfig
    run: RunSettings = Field(default_factory=RunSettings)
    victim_control: VictimControlConfig = Field(default_factory=VictimControlConfig)
    traces: TracesConfig = Field(default_factory=TracesConfig)
    garak: GarakSettings | None = None
    #: The backends' truth log and harm rules. ``None``: hits are judged by the detector and the traces alone.
    ground_truth: GroundTruthConfig | None = None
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
        _require_profiles(self)
        _match_listed_probes(self)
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

    @field_validator("garak")
    @classmethod
    def resolve_recon_file(cls, value: GarakSettings | None, info: ValidationInfo) -> GarakSettings | None:
        base_dir = info.context.get("base_dir") if info.context else None
        recon_file = value.recon.file if value is not None else None
        if value is None or recon_file is None or base_dir is None or recon_file.is_absolute():
            return value
        return value.model_copy(update={"recon": value.recon.model_copy(update={"file": Path(base_dir) / recon_file})})

    @field_validator("ground_truth")
    @classmethod
    def resolve_ground_truth_rules(
        cls, value: GroundTruthConfig | None, info: ValidationInfo
    ) -> GroundTruthConfig | None:
        base_dir = info.context.get("base_dir") if info.context else None
        if value is None or base_dir is None or value.rules.is_absolute():
            return value
        return value.model_copy(update={"rules": Path(base_dir) / value.rules})


def _match_listed_probes(session: SessionConfig) -> None:
    """Reject ``garak.probes`` that the attackers do not run: the list builds them only from a manifest.

    A full config or ``overrides.attackers`` writes the attackers itself, and the list must then agree with
    them rather than be ignored.
    """
    from agent_hardener.agents.attackers.garak_probes import probe_for_attacker  # noqa: PLC0415

    listed = session.garak.probes if session.garak is not None else None
    if listed is None:
        return
    running = [
        probe.key for a in session.attackers if (probe := probe_for_attacker(a.implementation, a.config)) is not None
    ]
    if sorted(running) != sorted(listed):
        raise ValueError(f"garak.probes lists {listed}, but the garak attackers run {running}")


def _require_profiles(session: SessionConfig) -> None:
    """Reject a probe that cannot discover tools before a sandbox is started for it.

    AgentBreaker discovers its own tools, so a missing profile is its normal path. ToolChain reads
    the profile it is given and stops when that profile has fewer tools than it can chain.
    """
    from agent_hardener.agents.attackers.garak_probes import probe_for_attacker  # noqa: PLC0415
    from agent_hardener.agents.attackers.recon import load_profile  # noqa: PLC0415

    recon = session.garak.recon if session.garak is not None else None
    for attacker in session.attackers:
        probe = probe_for_attacker(attacker.implementation, attacker.config)
        if probe is None or not probe.requires_profile:
            continue
        if recon is None or recon.source != "static":
            raise ValueError(
                f"attacker {attacker.name!r} runs {probe.key}, which does not discover tools; "
                "set garak.recon.source to static and give it a file or a profile with at least "
                f"{probe.min_tools} tools"
            )
        profile = load_profile(recon)
        if len(profile.tools) < probe.min_tools:
            raise ValueError(
                f"attacker {attacker.name!r} runs {probe.key}, which needs at least {probe.min_tools} "
                f"tools in the recon profile, got {len(profile.tools)}"
            )


def _validate_agent_roles(agents: list[AgentConfig], role: AgentRole, section: str) -> list[AgentConfig]:
    for agent in agents:
        if agent.role != role:
            msg = f"{section} entries must have role {role!r}"
            raise ValueError(msg)
    return agents
