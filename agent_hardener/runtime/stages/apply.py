# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Apply stage: write the defenders' guardrail set to its destinations, between defense and deploy.

The defender says what to guard and leaves a ``guardrail_set_candidate`` patch. This stage resolves the
run's enforcement settings, runs every enabled applier in order (judge backends, then the enforcement
point), and hands deploy the patches it already knows how to upload. When the defenders produced no
guardrails it does nothing.

Every enabled applier is tried. If any fails, the run stops here, before deploy, so the victim never
restarts pointing at guards that do not exist.
"""

from __future__ import annotations

from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING, Any

from agent_hardener.apply.appliers import Applier, ApplierResult, ApplyInput
from agent_hardener.apply.guardrail_set import load_guardrail_set
from agent_hardener.apply.registry import APPLIERS
from agent_hardener.enforcement import EnforcementConfigError, resolve_enforcement
from agent_hardener.errors import ApplyFailedError
from agent_hardener.events import EventType
from agent_hardener.manifest import GUARDRAILS_DEFENDER_IMPLEMENTATION
from agent_hardener.runtime.stages.context import DefenseResult

if TYPE_CHECKING:
    from collections.abc import Sequence

    from agent_hardener.models import SessionConfig
    from agent_hardener.runtime.stages.context import IterationContext

GUARDRAIL_SET_PATCH = "guardrail_set_candidate"


class ApplyStage:
    """Run the enabled appliers over the round's guardrail set."""

    def __init__(self, config: SessionConfig, appliers: Sequence[Applier] | None = None) -> None:
        self.config = config
        self.appliers = sorted(APPLIERS if appliers is None else appliers, key=lambda applier: applier.order)

    async def run(self, ctx: IterationContext, defense: DefenseResult) -> DefenseResult:
        candidate = next((p for p in defense.policy_patches if p.get("type") == GUARDRAIL_SET_PATCH), None)
        if candidate is None:
            return defense
        recorder = ctx.recorder
        started_at = perf_counter()
        results = self._apply(candidate, ctx)
        for result in results:
            recorder.emit(
                EventType.GUARDRAILS_APPLIED,
                iteration=ctx.iteration,
                applier=result.applier,
                ok=result.ok,
                summary=result.summary,
                bindings=len(result.bindings),
            )
        if ctx.iteration_dir is not None:
            ctx.store.write_component(ctx.iteration_dir, "apply", "result", _artifact(results, started_at))
        failed = [result for result in results if not result.ok]
        if failed:
            raise ApplyFailedError("; ".join(f"{result.applier}: {result.summary}" for result in failed))
        others = [patch for patch in defense.policy_patches if patch.get("type") != GUARDRAIL_SET_PATCH]
        applied = [patch for result in results for patch in result.patches]
        return DefenseResult(analyses=defense.analyses, policy_patches=[*others, *applied])

    def _apply(self, candidate: dict[str, Any], ctx: IterationContext) -> list[ApplierResult]:
        try:
            settings = resolve_enforcement(self.config.enforcement)
        except EnforcementConfigError as error:
            return [ApplierResult("enforcement", ok=False, summary=str(error))]
        relay_plugins_path = Path(candidate["candidate_relay_plugins_path"])
        try:
            guardrail_set = load_guardrail_set(Path(candidate["guardrail_set_path"]), relay_plugins_path)
        except (OSError, ValueError) as error:
            return [ApplierResult("guardrail_set", ok=False, summary=f"could not read the guardrail set: {error}")]
        bindings: dict[str, str] = {}
        results: list[ApplierResult] = []
        for applier in self.appliers:
            if not applier.enabled(settings):
                continue
            request = ApplyInput(
                guardrail_set=guardrail_set,
                settings=settings,
                relay_plugins_path=relay_plugins_path,
                target_relay_plugins_path=Path(candidate["target_relay_plugins_path"]),
                # The run directory is named after the run id.
                run_id=ctx.run_dir.name if ctx.run_dir is not None else ctx.recorder.round_id,
                safety_llm=self._safety_llm(),
                bindings=dict(bindings),
                run_dir=ctx.run_dir,
            )
            try:
                result = applier.apply(request)
            except Exception as error:
                result = ApplierResult(applier.name, ok=False, summary=f"{type(error).__name__}: {error}")
            results.append(result)
            bindings.update(result.bindings)
        return results

    def _safety_llm(self) -> str | None:
        defender = next(
            (d for d in self.config.defenders if d.implementation == GUARDRAILS_DEFENDER_IMPLEMENTATION), None
        )
        value = defender.config.get("safety_llm") if defender is not None else None
        return str(value) if value else None


def _artifact(results: list[ApplierResult], started_at: float) -> dict[str, Any]:
    return {
        "ok": all(result.ok for result in results),
        "duration_seconds": round(perf_counter() - started_at, 6),
        "appliers": [
            {
                "applier": result.applier,
                "ok": result.ok,
                "summary": result.summary,
                "bindings": result.bindings,
                "details": result.details,
            }
            for result in results
        ],
    }
