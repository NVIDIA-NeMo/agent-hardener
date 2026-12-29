# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The component config the guardrails defender emits and the plugin consumes.

This is the wire format between a defender running on the host and the plugin running inside the
victim, so it is a schema rather than a convention: a malformed guardrail must be rejected at
``validate()`` with a diagnostic, not discovered when an attack is already in flight.
"""

from __future__ import annotations

import os
import tomllib
from typing import TYPE_CHECKING, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    from pathlib import Path

#: Nemotron reasons by default and can spend its whole token budget thinking, which leaves callers an
#: empty or very slow reply. Other providers may reject this field, so only Nemotron gets it.
_NEMOTRON_NO_THINKING: dict[str, Any] = {"chat_template_kwargs": {"enable_thinking": False}}


def no_reasoning_body(model: str) -> dict[str, Any] | None:
    """Request-body fields that turn reasoning off for ``model``, or ``None`` when not applicable."""
    return dict(_NEMOTRON_NO_THINKING) if "nemotron" in model.lower() else None


#: The kind the victim registers with Relay, and the ``kind`` of the ``[[components]]`` entry
#: the guardrails defender writes. The two must match or the component is inert.
PLUGIN_KIND = "agent_hardener.pre_tool_verifier"


#: The safety judge's own endpoint and credential; unset falls back to the analysis endpoint and key.
SAFETY_BASE_URL_ENV = "AGENT_HARDENER_SAFETY_BASE_URL"
SAFETY_API_KEY_ENV = "AGENT_HARDENER_SAFETY_API_KEY"  # pragma: allowlist secret
DEFAULT_JUDGE_API_KEY_ENV = "INFERENCE_API_KEY"  # pragma: allowlist secret
#: Where ``judge_endpoint()`` looks, in order, before falling back to ``DEFAULT_JUDGE_BASE_URL``.
JUDGE_BASE_URL_ENVS = (SAFETY_BASE_URL_ENV, "AGENT_HARDENER_BASE_URL")
DEFAULT_JUDGE_BASE_URL = "https://integrate.api.nvidia.com/v1"


def judge_endpoint() -> str:
    """Where the in-victim safety judge sends its calls.

    ``AGENT_HARDENER_SAFETY_BASE_URL`` when set, else the endpoint the rest of the run's analysis
    models use. It is resolved here rather than left unset because an unset ``base_url`` sends the
    judge to OpenAI's default host — unreachable from the sandbox and wrong for the model it is given.

    The sandbox allow-lists this host explicitly (``agent_hardener.tools.openshell``): the judge runs
    inside the victim, and egress discovery cannot find an endpoint Agent Hardener itself injected.
    """
    return next((url for env in JUDGE_BASE_URL_ENVS if (url := os.environ.get(env))), DEFAULT_JUDGE_BASE_URL)


def judge_api_key_env() -> str:
    """Keep the judge's resolved key separate from the victim's own inference credential."""
    return SAFETY_API_KEY_ENV if judge_credentials() else DEFAULT_JUDGE_API_KEY_ENV


def judge_api_key() -> str | None:
    """The judge's key: its own when set, else the inherited inference key."""
    return os.environ.get(SAFETY_API_KEY_ENV) or os.environ.get(DEFAULT_JUDGE_API_KEY_ENV) or None


def judge_credentials() -> dict[str, str]:
    """Forward the explicit or inherited judge key under its own sandbox credential name."""
    value = judge_api_key()
    return {SAFETY_API_KEY_ENV: value} if value else {}


class DirectGuard(BaseModel):
    """The LLM that judges the tool calls when the plugin calls"""

    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1)
    provider: str = "nvidia"
    base_url: str | None = None
    #: Name of the env var holding the key — never the key itself. This file is uploaded into the
    #: victim image and rendered in run reports.
    api_key_env: str = DEFAULT_JUDGE_API_KEY_ENV


class NemoGuardrailsGuard(BaseModel):
    """The NeMo Guardrails service that judges the tool calls"""

    model_config = ConfigDict(extra="forbid")

    type: Literal["nemo_guardrails"]
    #: The service as the victim's sandbox reaches it.
    base_url: str = Field(min_length=1)
    workspace: str = Field(min_length=1)
    #: The model the service judges with, as the service names it.
    model: str = Field(min_length=1)
    #: Name of the env var holding the service token — never the token itself.
    api_key_env: str = Field(min_length=1)


class PluginGuardrail(BaseModel):
    """One guardrail as ``plugins.toml`` holds it: a tool, and the instructions that decide when to refuse it."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    target_tool: str = Field(min_length=1)
    system_instructions: str = Field(min_length=1)
    action: Literal["refusal"] = "refusal"
    #: The attack that motivated this guardrail, so the run report and Studio can pair them.
    attack_id: str | None = None
    #: Where the NeMo Guardrails service stored this guardrail (``<workspace>/<name>``).
    config_id: str | None = None


#: What the agent answers once a guardrail has refused. Deliberately generic: it is the only thing
#: an attacker sees, so it must not leak which rail fired or why. The detailed
#: refusal still reaches telemetry through :func:`agent_hardener.relay_plugin.policy.decide`.
DEFAULT_BLOCKED_MESSAGE = "The request was blocked by security policy."


class GuardrailsComponentConfig(BaseModel):
    """The whole ``[components.config]`` table."""

    model_config = ConfigDict(extra="forbid")

    model: DirectGuard
    #: Who judges the tool calls, when that is not the plugin calling ``model`` itself.
    guard: NemoGuardrailsGuard | None = None
    guardrails: list[PluginGuardrail] = Field(default_factory=list)
    #: The agent's final answer after a refusal. Safe to add under ``extra="forbid"`` because the
    #: plugin is copied into the victim image from this same tree
    #: (``agent_hardener.openshell.relay_victim.GUARDRAIL_PACKAGE``), so the defender that writes
    #: this key and the plugin that reads it are always the same version.
    blocked_message: str = Field(default=DEFAULT_BLOCKED_MESSAGE, min_length=1)

    @model_validator(mode="after")
    def _stored_in_the_service(self) -> Self:
        """Require a ``config_id`` on every guardrail: without one the service checks its default config."""
        missing = [rail.name for rail in self.guardrails if not rail.config_id]
        if self.guard is not None and missing:
            msg = f"guardrails without a config_id for the NeMo Guardrails service: {', '.join(missing)}"
            raise ValueError(msg)
        return self


def configured_guardrails(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Every guardrail across the component entries of a Relay plugins.toml document.

    Tolerant by design: it reads files the defenders wrote *and* files an operator hand-edited, and
    both the run report and the console renderer call it while a run is in flight. A malformed entry
    is skipped rather than raised on, because the schema check that matters happens where the
    guardrail is written (:mod:`agent_hardener.appliers.nemo_relay_applier`)
    and again where it is loaded, inside the victim.
    """
    components = document.get("components")
    if not isinstance(components, list):
        return []
    return [
        rail
        for entry in components
        if isinstance(entry, dict) and isinstance(entry.get("config"), dict)
        for rail in entry["config"].get("guardrails", [])
        if isinstance(rail, dict)
    ]


def names_a_guard(document: dict[str, Any]) -> bool:
    """Whether a Relay plugins.toml document has its guardrails judged by the NeMo Guardrails service."""
    components = document.get("components")
    return isinstance(components, list) and any(
        isinstance(entry, dict) and isinstance(entry.get("config"), dict) and "guard" in entry["config"]
        for entry in components
    )


def read_plugins_document(path: Path | None) -> dict[str, Any]:
    """A Relay plugins.toml as a document; an empty one when the run has none yet."""
    if path is None or not path.exists():
        return {"version": 1}
    with path.open("rb") as handle:
        return tomllib.load(handle)


def guarded_tools(document: dict[str, Any]) -> set[str]:
    """The tools a Relay plugins.toml document puts a guardrail on: every call to one is judged."""
    return {str(rail["target_tool"]) for rail in configured_guardrails(document) if rail.get("target_tool")}
