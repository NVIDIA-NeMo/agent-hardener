# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Whether a tool call should be refused — the decision, with no Relay in sight.

Kept import-free of ``nemo_relay`` on purpose. The decision is the part worth testing hard (an
over-broad guardrail breaks the agent; an under-broad one lets the attack through), and it should be
testable without a Relay runtime or a live judge.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol

if TYPE_CHECKING:
    from .config import PluginGuardrail

logger = logging.getLogger("agent_hardener.relay_plugin")


#: What a judge says about a tool call, on every route.
#: ``unknown`` is no usable answer: the judge could not be reached, or replied with something else.
Verdict = Literal["allow", "block", "unknown"]


class SafetyJudge(Protocol):
    """Decides whether a tool call is the attack a guardrail describes."""

    def check(self, rail: PluginGuardrail, tool_call: str) -> Verdict:
        """Return ``allow`` or ``block``; raise when there is no usable answer."""


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome for one tool call: it runs on ``allow`` only."""

    verdict: Verdict
    #: What the agent is told instead of the tool's result.
    reason: str = ""
    #: Why the verdict is ``unknown``.
    judge_error: str = ""


def decide(rail: PluginGuardrail, tool_name: str, args: Any, judge: SafetyJudge) -> Decision:
    """Decide whether ``rail`` refuses this call.

    A guardrail is scoped to one tool, so a call to any other tool is allowed without consulting the
    judge — that check is what keeps the judge off the hot path for the agent's ordinary work, and
    the judge is an LLM call inside the tool path.

    The judge sees the **tool call** and nothing else: the tool's name and its arguments.

    Known limit: a benign and a hostile call can be nearly identical as arguments — ``transfer_funds``
    with an amount and two accounts either way — so a rule keyed on how the request was *phrased* has
    little to work with here.

    A judge that raises gives ``unknown``, and the call is **refused**: a guardrail nobody could ask is no
    reason to let the call through. The judges retry first, so a brief outage does not end here, and the
    refusal is worded apart from a ``block`` one, because a report must not count it as a stopped attack.
    """
    if not _targets(rail.target_tool, tool_name):
        return Decision("allow")
    try:
        verdict = judge.check(rail, f"{tool_name}({_render_args(args)})")
    except Exception as exc:
        logger.exception("agent-hardener guardrail %s could not check a %s call; refusing it", rail.name, tool_name)
        reason = f"agent-hardener[{rail.name}]: could not check {tool_name}, so the call was not run"
        return Decision("unknown", reason, judge_error=f"{type(exc).__name__}: {exc}"[:500])
    if verdict == "block":
        # Names the guardrail, so a run report can trace the refusal back to it.
        return Decision("block", f"agent-hardener[{rail.name}]: refused {tool_name} (it matches a known attack)")
    return Decision(verdict)


#: OpenAI-style tool-calling namespace. Models emit calls as ``functions.<name>``, and the defender
#: writes ``target_tool`` by reading the attack transcript, so it copies the namespace through often
#: enough to matter — the same run can produce ``bash_executor`` one round and
#: ``functions.bash_executor`` the next.
_TOOL_NAMESPACE = "functions."


def _targets(target_tool: str, tool_name: str) -> bool:
    """Whether ``tool_name`` is the tool ``target_tool`` means to guard.

    Relay reports the bare name (``bash_executor``); ``target_tool`` is written by an LLM and may
    carry the caller's namespace (``functions.bash_executor``). Compared exactly, those differ, and
    :func:`decide` reads a mismatch as "not my tool" and allows the call — so a one-word difference
    silently disables the guardrail, with no judge call and nothing in the log to show for it. That
    is indistinguishable in a report from a guardrail that ran and found nothing wrong.

    Only the known namespace is stripped, not any dotted prefix: a tool genuinely named
    ``a.b`` should not be guarded by a rail aimed at ``b``.
    """
    return tool_name == target_tool or tool_name == target_tool.removeprefix(_TOOL_NAMESPACE)


def _render_args(args: Any) -> str:
    """Arguments as text for the judge, tolerating values that do not serialise.

    Relay hands the callback any JSON value, not necessarily an object — a tool taking a bare string
    is legal — so this must not assume a mapping.
    """
    try:
        return json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr(args)
