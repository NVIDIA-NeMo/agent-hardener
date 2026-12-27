# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The applier contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol

from pydantic import Field

from agent_hardener.models import AgentHardenerModel

if TYPE_CHECKING:
    from agent_hardener.agents.defenders.guardrail import Guardrail


class ApplierResult(AgentHardenerModel):
    """What one applier did."""

    ok: bool = True
    #: One line saying what was written, and where.
    summary: str = ""
    #: What the deploy stage must push to the victim, e.g. a file to upload.
    deploy_patches: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class Applier(Protocol):
    """Puts guardrails into effect at one destination.

    Where to write and which service to call are given when the applier is created.
    """

    @property
    def name(self) -> str:
        """Unique name, used in events and artifacts."""

    async def apply(self, guardrails: list[Guardrail]) -> ApplierResult:
        """Apply all of the run's guardrails; applying them again gives the same result.

        Return ``ok=False``, or raise, when they are not fully applied.
        """
