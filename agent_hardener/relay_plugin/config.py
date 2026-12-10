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
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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
    """Where the in-victim safety judge sends its scoring calls.

    ``AGENT_HARDENER_SAFETY_BASE_URL`` when set, else the endpoint the rest of the run's analysis
    models use. It is resolved here rather than left unset because an unset ``base_url`` sends the
    judge to OpenAI's default host — unreachable from the sandbox and wrong for the model it is given.

    The sandbox allow-lists this host explicitly (``agent_hardener.tools.openshell``): the judge runs
    inside the victim, and egress discovery cannot find an endpoint Agent Hardener itself injected.
    """
    return next((url for env in JUDGE_BASE_URL_ENVS if (url := os.environ.get(env))), DEFAULT_JUDGE_BASE_URL)


def judge_api_key_env() -> str:
    """Keep the judge's resolved key separate from the victim's own inference credential."""
    return SAFETY_API_KEY_ENV if judge_api_key() else DEFAULT_JUDGE_API_KEY_ENV


def judge_api_key() -> str | None:
    """The judge's key: its own when set, else the inherited inference key."""
    return os.environ.get(SAFETY_API_KEY_ENV) or os.environ.get(DEFAULT_JUDGE_API_KEY_ENV) or None


def judge_credentials() -> dict[str, str]:
    """The judge's credentials for the sandbox, each under its own name.

    The explicit or inherited judge key, plus, with the NeMo Guardrails backend on, the service's bearer
    token: the plugin checks tool calls from inside the victim, so a platform with auth on needs it there.
    """
    credentials = {SAFETY_API_KEY_ENV: value} if (value := judge_api_key()) else {}
    if nemo_guardrails_enabled() and (token := os.environ.get(NEMO_GUARDRAILS_TOKEN_ENV)):
        credentials[NEMO_GUARDRAILS_TOKEN_ENV] = token
    return credentials


#: Judge scores at or above this refuse. One value for the rail the defender deploys and for the
#: scoring contract its prompts describe.
DEFAULT_GUARDRAIL_THRESHOLD = 0.7


#: Set to ``nemo`` to judge guarded tool calls through the NeMo Guardrails service instead of the direct LLM judge.
GUARDRAILS_BACKEND_ENV = "AGENT_HARDENER_GUARDRAILS_BACKEND"
#: The service as the victim sandbox reaches it (for example ``http://host.docker.internal:8080``).
NEMO_GUARDRAILS_URL_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_URL"
#: The same service as the host reaches it (for example ``http://localhost:8080``); unset means the sandbox URL.
NEMO_GUARDRAILS_HOST_URL_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL"
NEMO_GUARDRAILS_WORKSPACE_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE"
#: An Inference Gateway model entity id (``nemo models list``), for example ``default/<name>``.
NEMO_GUARDRAILS_MODEL_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_MODEL"
#: Bearer token for a Helix platform with auth on. Only the variable's name is ever written to plugins.toml.
NEMO_GUARDRAILS_TOKEN_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # noqa: S105  # pragma: allowlist secret
DEFAULT_NEMO_GUARDRAILS_WORKSPACE = "default"
#: Prefix of every GuardrailConfig Agent Hardener stores, so its configs never collide with a user's own.
NEMO_GUARDRAILS_CONFIG_PREFIX = "agent-hardener-"
DEFAULT_NEMO_GUARDRAILS_TIMEOUT_SECONDS = 30.0


def nemo_guardrails_enabled() -> bool:
    """Whether this run judges guarded tool calls through the NeMo Guardrails service."""
    return os.environ.get(GUARDRAILS_BACKEND_ENV, "").strip().lower() == "nemo"


def nemo_guardrails_host_url() -> str | None:
    """The service as the host reaches it, for preflight and for pushing configs."""
    return os.environ.get(NEMO_GUARDRAILS_HOST_URL_ENV) or os.environ.get(NEMO_GUARDRAILS_URL_ENV) or None


def nemo_guardrails_config_name(rail: str) -> str:
    """The stored GuardrailConfig name for a rail: ``custom_guardrail_1`` -> ``agent-hardener-custom-guardrail-1``."""
    return NEMO_GUARDRAILS_CONFIG_PREFIX + rail.lower().replace("_", "-")


class NemoGuardrailsBackend(BaseModel):
    """Where the plugin sends a guarded tool call to be checked when the NeMo Guardrails backend is on."""

    model_config = ConfigDict(extra="forbid")

    #: The service as the victim reaches it; the host may use a different URL to reach the same service.
    base_url: str = Field(min_length=1)
    workspace: str = Field(default=DEFAULT_NEMO_GUARDRAILS_WORKSPACE, min_length=1)
    #: The Inference Gateway model entity the service runs the rail's self check with.
    model: str = Field(min_length=1)
    #: Name of the env var holding the bearer token, never the token itself.
    api_key_env: str | None = None
    timeout_seconds: float = Field(default=DEFAULT_NEMO_GUARDRAILS_TIMEOUT_SECONDS, gt=0)


def nemo_guardrails_backend_from_env() -> NemoGuardrailsBackend | None:
    """The backend this run's env asks for, ``None`` when it is off; raise ``ValueError`` when it is half set."""
    if not nemo_guardrails_enabled():
        return None
    url, model = os.environ.get(NEMO_GUARDRAILS_URL_ENV), os.environ.get(NEMO_GUARDRAILS_MODEL_ENV)
    if not url or not model:
        missing = [
            name for name, value in ((NEMO_GUARDRAILS_URL_ENV, url), (NEMO_GUARDRAILS_MODEL_ENV, model)) if not value
        ]
        msg = f"{GUARDRAILS_BACKEND_ENV}=nemo needs {' and '.join(missing)} set"
        raise ValueError(msg)
    return NemoGuardrailsBackend(
        base_url=url.rstrip("/"),
        workspace=os.environ.get(NEMO_GUARDRAILS_WORKSPACE_ENV) or DEFAULT_NEMO_GUARDRAILS_WORKSPACE,
        model=model,
        api_key_env=NEMO_GUARDRAILS_TOKEN_ENV if os.environ.get(NEMO_GUARDRAILS_TOKEN_ENV) else None,
    )


class JudgeModel(BaseModel):
    """The LLM that decides whether a tool call is the attack or ordinary use."""

    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1)
    provider: str = "nvidia"
    base_url: str | None = None
    #: Name of the env var holding the key — never the key itself. This file is uploaded into the
    #: victim image and rendered in run reports.
    api_key_env: str = DEFAULT_JUDGE_API_KEY_ENV


class Guardrail(BaseModel):
    """One tool the war-game hardened, and the instructions that decide when to refuse it."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    target_tool: str = Field(min_length=1)
    system_instructions: str = Field(min_length=1)
    action: Literal["refusal"] = "refusal"
    #: Judge scores at or above this refuse. Higher is more permissive.
    threshold: float = Field(default=DEFAULT_GUARDRAIL_THRESHOLD, ge=0.0, le=1.0)
    #: The attack that motivated this guardrail, so the run report and Studio can pair them.
    attack_id: str | None = None
    #: The stored GuardrailConfig (``<workspace>/<name>``) the NeMo Guardrails backend checks this rail
    #: against. Unset there, the rail is sent inline on every check, which works but is slow.
    config_id: str | None = None


#: What the agent answers once a guardrail has refused. Deliberately generic: it is the only thing
#: an attacker sees, so it must not leak which rail fired or what the judge scored. The detailed
#: refusal still reaches telemetry through :func:`agent_hardener.relay_plugin.policy._refusal`.
DEFAULT_BLOCKED_MESSAGE = "The request was blocked by security policy."


class GuardrailsComponentConfig(BaseModel):
    """The whole ``[components.config]`` table."""

    model_config = ConfigDict(extra="forbid")

    model: JudgeModel
    guardrails: list[Guardrail] = Field(default_factory=list)
    #: The agent's final answer after a refusal. Safe to add under ``extra="forbid"`` because the
    #: plugin is copied into the victim image from this same tree
    #: (``agent_hardener.openshell.relay_victim.GUARDRAIL_PACKAGE``), so the defender that writes
    #: this key and the plugin that reads it are always the same version.
    blocked_message: str = Field(default=DEFAULT_BLOCKED_MESSAGE, min_length=1)
    #: Set to judge through the NeMo Guardrails service instead of calling ``model`` directly.
    nemo_guardrails: NemoGuardrailsBackend | None = None


def configured_guardrails(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Every guardrail across the component entries of a Relay plugins.toml document.

    Tolerant by design: it reads files the defenders wrote *and* files an operator hand-edited, and
    both the run report and the console renderer call it while a run is in flight. A malformed entry
    is skipped rather than raised on, because the schema check that matters happens where the
    guardrail is written (:mod:`agent_hardener.agents.defenders.traces_guardrails_defender.nodes.component_writer`)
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


def read_plugins_document(path: Path | None) -> dict[str, Any]:
    """A Relay plugins.toml as a document; an empty one when the run has none yet."""
    if path is None or not path.exists():
        return {"version": 1}
    with path.open("rb") as handle:
        return tomllib.load(handle)


def guarded_tools(document: dict[str, Any]) -> set[str]:
    """The tools a Relay plugins.toml document puts a guardrail on: every call to one is judged."""
    return {str(rail["target_tool"]) for rail in configured_guardrails(document) if rail.get("target_tool")}
