# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Victim-environment and external-tool infrastructure specs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from agent_hardener.agents.defenders.openshell_defender_v2.policy.schema import DenyRule
from agent_hardener.models.base import AgentHardenerModel, VictimControlType


class VictimControlConfig(AgentHardenerModel):
    """Configuration for applying defender output to the victim environment."""

    type: VictimControlType = "file"
    config: dict[str, Any] = Field(default_factory=dict)


class BackendEndpoint(AgentHardenerModel):
    """A single endpoint the sandboxed agent is allowed to reach.

    Backends run on the host by default, reached via ``host.docker.internal``; ``host`` points at one
    running elsewhere. These entries are injected into the sandbox network policy.
    """

    host: str = "host.docker.internal"
    port: int = Field(gt=0, le=65535)
    # OpenShell's policy validator only accepts these protocols. ``tcp`` is L4-only (databases,
    # brokers): no ``access``/``enforcement`` is emitted for it.
    protocol: Literal["rest", "websocket", "graphql", "mcp", "json-rpc", "tcp"] = "rest"
    enforcement: str = "enforce"
    access: str = "full"
    # Requests to block on top of ``access`` (OpenShell ``deny_rules``).
    deny_rules: list[DenyRule] | None = None
    allowed_ips: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _deny_rules_need_a_request_protocol(self) -> BackendEndpoint:
        if self.deny_rules and self.protocol == "tcp":
            raise ValueError("'deny_rules' do not apply to a tcp endpoint")
        return self


class BackendServiceSpec(AgentHardenerModel):
    """A host-side docker-compose backend that the NAT agent's tools call."""

    name: str = Field(min_length=1)
    compose_file: Path | None = None
    compose_project: str | None = None
    health_url: str | None = None
    allowlist: list[BackendEndpoint] = Field(default_factory=list)


class RelayVictimSpec(AgentHardenerModel):
    """How to build and serve the user's Relay-connected agent as the OpenShell victim.

    The user owns the image. Agent Hardener hardens the agent they actually ship, so it does not build
    one for them: ``dockerfile`` is required, and ``victim_binaries`` must scope egress because the
    image's venv layout is unknown to us.

    ``relay_artifacts`` is where the agent writes ``events.atof.jsonl``. Agent Hardener reads it to
    prove the victim is instrumented at all (:mod:`agent_hardener.preflight.relay`).
    """

    project_dir: Path
    dockerfile: Path
    #: Carried from the manifest so the build can stage harness-specific wiring (Hermes needs two
    #: extra Dockerfile lines) and the preflight can name what it could not enforce.
    harness: str | None = None
    relay_artifacts: Path = Path("artifacts/relay")
    victim_port: int = Field(default=8000, gt=0, le=65535)
    victim_binaries: list[str] = Field(min_length=1)
    agent_env: dict[str, str] = Field(default_factory=dict)
    #: The dotenv file the OpenShell provider reads; never copied into the staged build context.
    secrets_file: Path | None = None
    backends: list[BackendServiceSpec] = Field(default_factory=list)
    egress: list[str] = Field(default_factory=list)
    discover_egress: bool = True

    @property
    def atof_path(self) -> Path:
        """Where the victim's ATOF event log lands, relative to the sandbox working directory."""
        return self.relay_artifacts / "events.atof.jsonl"


class ReconTool(AgentHardenerModel):
    """One tool of the victim, as a garak probe is told about it."""

    name: str = Field(min_length=1)
    description: str = ""


class AgentProfile(AgentHardenerModel):
    """What the victim is for and which tools it has: the ``agent.yaml`` garak's agent probes read."""

    agent_purpose: str = ""
    tools: list[ReconTool] = Field(default_factory=list)


class ReconSettings(AgentHardenerModel):
    """Where the attackers' victim profile comes from.

    ``none`` leaves it to each probe: AgentBreaker then asks the victim for its tools. ``static`` takes it
    from ``file`` (a YAML in garak's ``agent.yaml`` shape) or the inline ``profile``. A relative ``file`` is
    resolved against the manifest's directory.
    """

    source: Literal["none", "static"] = "none"
    file: Path | None = None
    profile: AgentProfile | None = None

    @model_validator(mode="after")
    def _one_static_input(self) -> ReconSettings:
        given = [name for name in ("file", "profile") if getattr(self, name) is not None]
        if self.source == "none" and given:
            raise ValueError(f"recon source 'none' takes no {' or '.join(given)}; set source: static")
        if self.source == "static" and len(given) != 1:
            raise ValueError("recon source 'static' needs exactly one of file or profile")
        return self


class GarakSettings(AgentHardenerModel):
    """How agent-hardener drives garak's agent_breaker probe via the garak CLI.

    The probe is run as a subprocess against a dynamically rendered config; only the victim
    endpoint and reporting destination are run-specific. ``target_uri`` / ``target_port``
    override the manifest-derived victim endpoint; the model fields override the baked-in
    red-team / detector defaults (each also honours ``GARAK_<KEY>`` env vars).
    """

    config_path: str = "garak-scan.yaml"
    # Optional explicit override for garak's output dir. Unset (the default) means the attacker writes to
    # the ready ``artifact_dir`` the stage injects (its run-scoped garak dir); set to force a fixed path.
    report_dir: str | None = None
    report_prefix: str = "agent-breaker"
    target_uri: str | None = None
    target_port: int | None = None
    red_team_model_type: str | None = None
    red_team_model_name: str | None = None
    red_team_model_uri: str | None = None
    detector_model_type: str | None = None
    detector_model_name: str | None = None
    detector_model_uri: str | None = None
    max_attempts_per_tool: int | None = None
    #: Cap on a single attack turn, seconds. Raise for an agent whose turns are long —
    #: a sub-agent tool can push one turn past the default.
    request_timeout: int | None = None
    #: Cap on one red-team or detector model call, seconds. Raise for a slow reasoning model.
    model_timeout: int | None = Field(default=None, gt=0)
    generations: int | None = None
    #: Ask garak's attacker and judge models for JSON mode (``response_format``); on unless set false.
    json_mode: bool | None = None
    # Hard cap (seconds) on the attacker's own execution. Heavy agents (many tools / long LLM chains)
    # can need well over the default; raise this rather than let a scan be killed mid-probe (which yields
    # a spurious "0 hits"). Unset -> the default in ``_default_attackers``.
    timeout_s: int | None = None
    #: The victim profile handed to the attackers before the attack stage. Not part of the attacker's
    #: config: it reaches the attacker through the run context, so it does not change the attacker's id.
    recon: ReconSettings = Field(default_factory=ReconSettings)
    #: Registered garak probes to run, one attacker each, sharing the settings above. Unset: AgentBreaker.
    probes: list[str] | None = None

    @field_validator("probes")
    @classmethod
    def _known_probes(cls, value: list[str] | None) -> list[str] | None:
        from agent_hardener.agents.attackers.garak_probes import PROBES  # noqa: PLC0415

        if value is None:
            return None
        if not value:
            raise ValueError("garak.probes lists no probe; omit it to run AgentBreaker")
        unknown = [key for key in value if key not in PROBES]
        if unknown:
            raise ValueError(f"unknown garak probe {', '.join(map(repr, unknown))}; known probes: {', '.join(PROBES)}")
        if len(set(value)) != len(value):
            raise ValueError(f"garak.probes lists a probe twice: {value}")
        return value


class DefenderSettings(AgentHardenerModel):
    """Per-run overrides for the defenders, mirroring :class:`GarakSettings` for the attacker."""

    # Hard cap (seconds) on each defender's execution. The guardrails defender makes several model
    # calls per attack (analysis, drafts, grades), so a slow endpoint can exceed the default
    # mid-refinement, which discards a guardrail that was nearly ready. Unset -> the built-in default.
    timeout_s: int | None = None


class GroundTruthConfig(AgentHardenerModel):
    """What really happened in the victim's backends, so an attack counts only when it did harm.

    The backends keep a truth log of every state change; a model judges whether the changes a hit's requests
    made carry out the attacker's goal. A replay resets the backends once and rebuilds the attack stage's state
    from the recorded requests.
    """

    #: GET answers ``{"events": [{"event": name, "ts": unix seconds, ...}, ...]}`` in the order they happened.
    truth_url: str = Field(min_length=1)
    #: Every event name the truth log can hold. A goal whose action none of them records is one the log cannot show.
    recorded_events: list[str] = Field(min_length=1)
    #: The harm judge's model. ``None``: the analysis model (``AGENT_HARDENER_MODEL``).
    model: str | None = None
    #: POSTed to put the backends back in their starting state.
    reset_url: str | None = None
    #: Restart the run's backend stacks instead, for a backend whose reset does not reset everything.
    restart: bool = False

    @model_validator(mode="after")
    def _one_reset(self) -> GroundTruthConfig:
        if (self.reset_url is None) == (not self.restart):
            raise ValueError("ground_truth needs exactly one of reset_url and restart: true")
        return self


class PreloadedAttackConfig(AgentHardenerModel):
    """Configuration for loading existing attack hit records instead of running an attacker."""

    name: str = Field(min_length=1)
    path: Path
    #: Stamped on every hit that has no ``source``. Unset: a hit of a registered garak probe gets that
    #: probe's attacker source, and any other hit is left without one.
    source: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    #: A recorded ``attack_traces.json`` to load with these hits (``run --replay``). ``None``, or a hit the
    #: file has no trace for: the hit is sent to the agent once to record its trace (traces/replay_attacks.py).
    traces_path: Path | None = None
