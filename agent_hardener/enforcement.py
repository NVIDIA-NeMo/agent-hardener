# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Resolve the run's enforcement settings: the manifest's ``enforcement:`` block, overridden by env.

Env variables are how Helix configures a run, so each one overrides its manifest setting. The
settings a route needs are checked here, after the merge, so a value can come from either source.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from agent_hardener.llm import default_model
from agent_hardener.models.enforcement import EnforcementSettings

if TYPE_CHECKING:
    from collections.abc import Mapping

ROUTE_ENV = "AGENT_HARDENER_ENFORCEMENT_ROUTE"

#: Env variable -> the ``nemo_guardrails`` setting it overrides.
NEMO_GUARDRAILS_ENVS: dict[str, str] = {
    "AGENT_HARDENER_NEMO_GUARDRAILS_URL": "url",
    "AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL": "host_url",
    "AGENT_HARDENER_NEMO_GUARDRAILS_ALLOWED_IPS": "allowed_ips",
    "AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE": "workspace",
    "AGENT_HARDENER_NEMO_GUARDRAILS_MODEL": "model",
    "AGENT_HARDENER_NEMO_GUARDRAILS_CLEANUP": "cleanup",
}


class EnforcementConfigError(ValueError):
    """The merged enforcement settings are missing something the chosen route needs."""


def resolve_enforcement(
    block: EnforcementSettings | Mapping[str, Any] | None, env: Mapping[str, str] | None = None
) -> EnforcementSettings:
    """The run's enforcement settings: ``block`` with every set env variable applied on top.

    Raises :class:`EnforcementConfigError` when the result cannot run: the service route without the
    service's sandbox-side URL or model, or with an HTTP guard, which the service cannot call.
    """
    env = os.environ if env is None else env
    data = _as_dict(block)
    if route := env.get(ROUTE_ENV, "").strip():
        data["route"] = route
    service = data.setdefault("nemo_guardrails", {})
    for name, key in NEMO_GUARDRAILS_ENVS.items():
        value = env.get(name, "").strip()
        if value:
            service[key] = (
                [part.strip() for part in value.split(",") if part.strip()] if key == "allowed_ips" else value
            )
    try:
        settings = EnforcementSettings.model_validate(data)
    except ValidationError as error:
        raise EnforcementConfigError(f"invalid enforcement settings: {error}") from error
    _require_route_settings(settings)
    return settings


def guard_model(settings: EnforcementSettings, safety_llm: str | None) -> str:
    """The LLM judge's model: ``enforcement.guard.model``, else the defender's ``safety_llm``, else the analysis model."""
    return settings.guard.model or safety_llm or default_model()


def _as_dict(block: EnforcementSettings | Mapping[str, Any] | None) -> dict[str, Any]:
    if block is None:
        return {}
    if isinstance(block, EnforcementSettings):
        return block.model_dump(mode="json", exclude_unset=True)
    return {key: dict(value) if isinstance(value, dict) else value for key, value in block.items()}


def _require_route_settings(settings: EnforcementSettings) -> None:
    if settings.route != "nemo_guardrails":
        if settings.guard.type == "http" and not settings.guard.base_url:
            raise EnforcementConfigError("enforcement.guard.type 'http' needs enforcement.guard.base_url")
        return
    service = settings.nemo_guardrails
    missing = [
        f"enforcement.nemo_guardrails.{key} ({env})"
        for env, key in NEMO_GUARDRAILS_ENVS.items()
        if key in {"url", "model"} and not getattr(service, key)
    ]
    if missing:
        raise EnforcementConfigError(f"the nemo_guardrails route needs {' and '.join(missing)}")
    if settings.guard.type != "llm":
        raise EnforcementConfigError(
            "the nemo_guardrails route runs an LLM guard inside the service; set enforcement.guard.type to 'llm'"
        )
