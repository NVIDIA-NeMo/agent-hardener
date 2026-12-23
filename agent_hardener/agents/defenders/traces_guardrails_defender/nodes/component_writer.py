# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Append the rail to the run's guardrail set.

The defender says *what* to guard and never *how* or *where*: each rail (``custom_guardrail_N``) names
the tool the grounded analysis chose and the block and allow criteria, and goes into the run's neutral
guardrail set (:mod:`agent_hardener.apply.guardrail_set`). The Apply stage then writes the set to its
destinations: the NeMo Guardrails service when that route is on, and NeMo Relay's ``plugins.toml``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agent_hardener.apply.guardrail_set import (
    GuardrailSet,
    GuardrailSpec,
    append_rail,
    guardrail_set_path,
    render_guardrail_set,
)
from agent_hardener.llm import default_model
from agent_hardener.models import DefenderOutput
from agent_hardener.relay_plugin.config import (
    PLUGIN_KIND,
    JudgeModel,
    judge_api_key_env,
    judge_endpoint,
    read_plugins_document,
)

from ..schemas import Outcome
from ..state import DefenderState  # noqa: TC001 - LangGraph reads node annotations at runtime

if TYPE_CHECKING:
    from pathlib import Path

#: The defender's output kind: the manager turns it into a ``guardrail_set_candidate`` patch for Apply.
GUARDRAIL_SET_RESOURCE = "guardrail_set"


def component_writer_node(state: DefenderState) -> dict[str, Any]:
    """Append the chosen rail to the run's guardrail set."""
    rail, analysis = state.rail, state.vulnerability_analysis
    if rail is None or analysis is None:  # unreachable: routing only sends generated rails here
        msg = "component_writer_node needs a rail"
        raise ValueError(msg)
    name, rendered = append_guardrail(
        state.input.relay_plugins_path,
        tool=rail.target_tool,
        instructions=rail.system_instructions,
        attack_id=state.attack,
    )
    grade = next((g for g in state.grades if g.iteration == rail.iteration), None)
    outcome = Outcome(
        attack=state.attack,
        status="applied",
        route="tool",
        fallback_reason=analysis.fallback_reason,
        tool_name=rail.target_tool,
        guardrail_name=name,
        grader_score=grade.score if grade else None,
        grader_iterations=len(state.drafts),
        lint_warnings=rail.lint_warnings,
    )
    output = DefenderOutput(
        ok=True,
        new_policy_yaml=rendered,
        iteration_count=len(state.drafts),
        resource_type=GUARDRAIL_SET_RESOURCE,
        guardrail_name=name,
    )
    return {"outcome": outcome, "output": output}


def append_guardrail(
    relay_plugins: Path | None,
    *,
    tool: str,
    instructions: str,
    attack_id: str | None = None,
) -> tuple[str, str]:
    """Add one ``custom_guardrail_N`` guarding ``tool`` to the set beside ``relay_plugins``.

    Returns its name and the rendered set. Without a plugins file (a defender run outside a war-game)
    nothing is written and the set holds only this rail.
    """
    if relay_plugins is None:
        rail = GuardrailSpec(
            name="custom_guardrail_1", target_tool=tool, instructions=instructions, attack_id=attack_id
        )
        return rail.name, render_guardrail_set(GuardrailSet(rails=[rail]))
    return append_rail(
        guardrail_set_path(relay_plugins),
        tool=tool,
        instructions=instructions,
        attack_id=attack_id,
        seed_plugins=relay_plugins,
    )


def planned_judge(relay_plugins: Path | None, safety_llm: str | None) -> JudgeModel:
    """The judge the victim will call: the one already in ``relay_plugins``, else the one a rail would write."""
    return JudgeModel.model_validate(_component_config(read_plugins_document(relay_plugins), safety_llm)["model"])


def _component_config(document: dict[str, Any], judge_model: str | None) -> dict[str, Any]:
    components = document.setdefault("components", [])
    for entry in components:
        if isinstance(entry, dict) and entry.get("kind") == PLUGIN_KIND:
            config: dict[str, Any] = entry.setdefault("config", {})
            config.setdefault("model", _judge_model(judge_model))
            return config
    fresh: dict[str, Any] = {"model": _judge_model(judge_model)}
    components.append({"kind": PLUGIN_KIND, "enabled": True, "config": fresh})
    return fresh


def _judge_model(model: str | None) -> dict[str, Any]:
    # Only the variable name of the key is written: this file is uploaded into the victim image.
    return {
        "provider": "nvidia",
        "api_key_env": judge_api_key_env(),
        # The sandbox allow-list and the judge both read judge_endpoint(), so they cannot disagree.
        "model": model or default_model(),
        "base_url": judge_endpoint(),
    }
