# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""How and where the defender's guardrails are enforced: the manifest's ``enforcement:`` block.

The defender says *what* to guard. These settings say which guard judges a guarded tool call and
which route the call takes to it:

- ``direct``: the Relay plugin inside the victim calls the guard itself (an LLM judge or an HTTP
  guard endpoint);
- ``nemo_guardrails``: the plugin calls the NeMo Guardrails service, which calls the guard model.

Validated leniently here, because environment variables may still fill in what the manifest leaves
out (:func:`agent_hardener.enforcement.resolve_enforcement`). The settings a route needs are
required there, once the manifest and the environment are merged.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from agent_hardener.models.base import AgentHardenerModel

EnforcementRoute = Literal["direct", "nemo_guardrails"]
GuardType = Literal["llm", "http"]
CleanupPolicy = Literal["keep", "on_run_end"]

#: The env var the service token is read from on the host and injected under in the sandbox.
DEFAULT_NEMO_GUARDRAILS_TOKEN_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # noqa: S105 - a variable name


class GuardSettings(AgentHardenerModel):
    """The guard that judges a guarded tool call."""

    type: GuardType = "llm"
    #: The LLM judge's model. Unset falls back to the guardrails defender's ``safety_llm``, then to the
    #: analysis model, so a run that sets ``safety_llm`` (as Helix does) keeps working unchanged.
    model: str | None = None
    #: The LLM judge's endpoint, or the HTTP guard's URL. Unset for an LLM judge keeps today's
    #: ``AGENT_HARDENER_SAFETY_BASE_URL`` resolution.
    base_url: str | None = None
    #: Name of the env var holding the guard's key, never the key itself.
    api_key_env: str | None = None


class NemoGuardrailsSettings(AgentHardenerModel):
    """Where the NeMo Guardrails service is and how the run uses it."""

    #: The service as the sandbox reaches it. Required on the service route, with no default: the right
    #: address depends on where the sandbox runs (``host.docker.internal`` only on local Docker).
    url: str | None = None
    #: The service as the host reaches it, for the Apply stage and preflight. Defaults to ``url``.
    host_url: str | None = None
    #: Private addresses the sandbox may reach the service on, such as a cluster IP range. OpenShell
    #: blocks private addresses unless they are listed.
    allowed_ips: list[str] = Field(default_factory=list)
    workspace: str = "default"
    #: The gateway model entity the service runs the guard on, sent with every check.
    model: str | None = None
    token_env: str = DEFAULT_NEMO_GUARDRAILS_TOKEN_ENV
    timeout_seconds: float = Field(default=30.0, gt=0)
    max_concurrent_checks: int = Field(default=4, ge=1)
    cleanup: CleanupPolicy = "keep"

    @property
    def effective_host_url(self) -> str | None:
        """The host-side URL: ``host_url``, else ``url``."""
        return self.host_url or self.url


class EnforcementSettings(AgentHardenerModel):
    """The whole ``enforcement:`` block."""

    route: EnforcementRoute = "direct"
    guard: GuardSettings = Field(default_factory=GuardSettings)
    nemo_guardrails: NemoGuardrailsSettings = Field(default_factory=NemoGuardrailsSettings)
