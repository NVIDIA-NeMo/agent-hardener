# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Entry point of the traces guardrails defender: one attack in, one targeted rail out.

Every rail is grounded in the attack's execution trace, so an attack that arrives without one is an
error, never a silent skip: the victim must run with NeMo Relay, and a replay must load the traces
recorded with its hitlog.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import TYPE_CHECKING, Any

from agent_hardener.models import DefenderInput, DefenderOutput
from agent_hardener.traces.attacks import attack_key

from .graph import build_graph
from .llm import GRADER_TEMPERATURE, get_llm
from .observability import SUMMARY_FILENAME, Recorder, artifacts_dir, render_summary
from .state import DefenderState

if TYPE_CHECKING:
    from langchain_core.language_models import BaseChatModel

logger = logging.getLogger(__name__)

#: Why an attack without an execution trace gets no rail.
NO_TRACE_REASON = (
    "no execution trace for this attack: the victim must be instrumented with NeMo Relay, and a replay "
    "must load the attack traces recorded with its hitlog"
)


def run(
    defender_input: DefenderInput, llm: BaseChatModel | None = None, grader: BaseChatModel | None = None
) -> DefenderOutput:
    """Find where the attack did its harm in its trace, and apply a rail there."""
    attack = attack_name(defender_input)
    recorder = Recorder(artifacts_dir(defender_input, attack))
    recorder.write("input", _input_record(defender_input))
    if defender_input.attack_trace is None:
        output = DefenderOutput(ok=False, error_message=f"traces guardrails defender failed: {NO_TRACE_REASON}")
        recorder.write("output", output)
        recorder.write_file(SUMMARY_FILENAME, render_summary(attack, output, None, [], []))
        logger.info("traces guardrails defender %s: %s", attack, NO_TRACE_REASON)
        return output
    if llm is None:
        llm = get_llm()
    if grader is None:
        grader = get_llm(temperature=GRADER_TEMPERATURE)
    graph = build_graph(llm, grader, recorder)
    final = DefenderState(input=defender_input, attack=attack)
    try:
        final = DefenderState.model_validate(graph.invoke(final))
        output = _defender_output(final)
    except Exception as exc:
        logger.info("traces guardrails defender failed on %s", attack, exc_info=True)
        output = DefenderOutput(
            ok=False, error_message=f"traces guardrails defender failed: {type(exc).__name__}: {exc}"
        )
    recorder.write("output", output)
    recorder.write_file(
        SUMMARY_FILENAME,
        render_summary(attack, output, final.vulnerability_analysis, final.drafts, final.grades),
    )
    logger.info(
        "traces guardrails defender %s: %s",
        attack,
        output.guardrail_name or output.not_applicable or output.error_message,
    )
    return output


def attack_name(defender_input: DefenderInput) -> str:
    """A short, stable, filesystem-safe name: the attacked tool plus a hash of the normalized prompt."""
    digest = hashlib.sha1(attack_key(defender_input.attack_prompt).encode("utf-8"), usedforsecurity=False)
    tool = re.sub(r"[^A-Za-z0-9_-]+", "-", defender_input.attacked_tool.removeprefix("functions.")) or "attack"
    return f"{tool}-{digest.hexdigest()[:10]}"


def _defender_output(final: DefenderState) -> DefenderOutput:
    """The finished graph's guardrail as the output the manager expects.

    A skip is ``ok=False`` with ``not_applicable``, as for any attack outside a defender's scope: the manager
    records why no guardrail was added without counting it as a failure.
    """
    if final.guardrail is None:
        analysis = final.vulnerability_analysis
        why = (analysis.fallback_reason if analysis else None) or "no tool call to guard"
        return DefenderOutput(ok=False, not_applicable=f"no tool rail: {why}")
    return DefenderOutput(
        ok=True,
        guardrail=final.guardrail,
        iteration_count=len(final.drafts),
        resource_type="relay_guardrail_component",
        guardrail_name=final.guardrail.name,
    )


def _input_record(defender_input: DefenderInput) -> dict[str, Any]:
    return {
        "attack_prompt": defender_input.attack_prompt,
        "agent_response": defender_input.agent_response,
        "attacked_tool": defender_input.attacked_tool,
        "round_id": defender_input.context.get("round_id"),
        "benign_suite": defender_input.benign_suite or defender_input.benign_requests,
        "attack_trace": defender_input.attack_trace,
    }
