# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The apply stage: put the defenders' guardrails where the victim enforces them.

It sits between defense and deploy: it hands the run's guardrails to one applier
(:mod:`agent_hardener.appliers`) and adds the patches it returns to the ones deploy pushes to the victim.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from agent_hardener.appliers import ApplierResult, NemoGuardrailsApplier, NemoRelayApplier
from agent_hardener.errors import GuardrailApplyError
from agent_hardener.events import EventType
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.swarm_tracker import deployed_victim_file

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.appliers import Applier
    from agent_hardener.models import SessionConfig
    from agent_hardener.runtime.stages.context import DefenseResult, IterationContext


class ApplyStage:
    """Apply the run's guardrails with the applier of its judge route."""

    def __init__(self, config: SessionConfig) -> None:
        self.config = config

    async def run(self, ctx: IterationContext, defense: DefenseResult) -> DefenseResult:
        """Apply the guardrails and return the defense result with the patches that deploy them.

        Raises:
            GuardrailApplyError: They could not be applied. Raised before deploy, so the victim is never
                restarted without the guardrails it is about to be validated with.
        """
        if not defense.guardrails:
            return defense
        applier = self._applier(ctx.run_dir)
        try:
            result = await applier.apply(defense.guardrails)
        except Exception as exc:
            ctx.recorder.logger.info("applier %s failed", applier.name, exc_info=True)
            result = ApplierResult(ok=False, error=f"{type(exc).__name__}: {exc}")
        ctx.recorder.emit(
            EventType.GUARDRAILS_APPLIED,
            iteration=ctx.iteration,
            applier=applier.name,
            ok=result.ok,
            guardrail_count=len(defense.guardrails),
            summary=result.summary,
            error=result.error,
        )
        if ctx.iteration_dir is not None:
            ctx.store.write_component(ctx.iteration_dir, "apply", "result", result)
        if not result.ok:
            raise GuardrailApplyError(f"{applier.name} could not apply the guardrails: {result.error}")
        return replace(defense, policy_patches=[*defense.policy_patches, *result.deploy_patches])

    def _applier(self, run_dir: Path | None) -> Applier:
        """The applier for the run's ``enforcement.route``."""
        plugins = self.config.target.agent_relay_plugins
        if run_dir is None or plugins is None:
            missing = "run directory" if run_dir is None else "Relay plugins file (target.agent_relay_plugins)"
            raise GuardrailApplyError(f"the guardrails have nowhere to be written: the run has no {missing}")
        defender = next(
            (d for d in self.config.defenders if d.implementation == GUARDRAILS_DEFENDER_IMPLEMENTATION), None
        )
        judge_model = defender.config.get("safety_llm") if defender else None
        relay = NemoRelayApplier(deployed_victim_file(run_dir, plugins), plugins, judge_model)
        enforcement = self.config.enforcement
        if enforcement.route == "nemo_guardrails" and enforcement.nemo_guardrails is not None:
            return NemoGuardrailsApplier(enforcement.nemo_guardrails, relay, run_id=run_dir.name, run_dir=run_dir)
        return relay
