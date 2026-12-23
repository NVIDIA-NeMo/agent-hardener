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
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from .config import Guardrail

logger = logging.getLogger("agent_hardener.relay_plugin")


class Verdict(StrEnum):
    """A guard's answer for one tool call: the statuses the NeMo Guardrails service's ``/checks`` returns.

    Every guard, on every route, answers with one of these, so the route never changes which calls are
    blocked.
    """

    #: The guard answered and the call is allowed.
    SUCCESS = "success"
    #: The guard answered and the call breaks the rail.
    BLOCKED = "blocked"
    #: No usable answer: an unparseable reply, a timeout, an HTTP error.
    UNKNOWN = "unknown"


class SafetyJudge(Protocol):
    """Judges whether a tool call breaks a guardrail."""

    def judge(self, rail: Guardrail, tool_name: str, args: str) -> Verdict:
        """Return the guard's verdict, or raise when it gave none."""


@dataclass(frozen=True, slots=True)
class Decision:
    """The outcome for one tool call."""

    refuse: bool
    reason: str = ""
    #: The guard's verdict; ``None`` when the rail does not guard this tool and no guard was asked.
    verdict: Verdict | None = None
    #: Why the guard gave no verdict. Set exactly when ``verdict`` is ``unknown``, so a report can tell a
    #: call refused for lack of an answer from one the guard blocked.
    judge_error: str = ""

    @property
    def latches(self) -> bool:
        """Only a real ``blocked`` verdict ends the request; a guard failure refuses this one call."""
        return self.verdict is Verdict.BLOCKED


def decide(rail: Guardrail, tool_name: str, args: Any, judge: SafetyJudge) -> Decision:
    """Decide whether ``rail`` refuses this call.

    A guardrail is scoped to one tool, so a call to any other tool is allowed without consulting the
    guard — that check is what keeps the guard off the hot path for the agent's ordinary work.

    The guard judges the **tool call**: its name and arguments, scoped to one tool by ``target_tool``.

    Known limit, inherited rather than introduced: a benign and a hostile call can be nearly
    identical as arguments — ``transfer_funds`` with an amount and two accounts either way — so a
    rule keyed on how the request was *phrased* has little to work with here.

    A guard that gives no verdict **refuses** the call (fail closed), the same as the NeMo Guardrails
    service does. The refusal does not latch the request, and it is recorded as ``unknown`` so a report
    never counts it as a working defense.
    """
    if not _targets(rail.target_tool, tool_name):
        return Decision(refuse=False)
    try:
        verdict = Verdict(judge.judge(rail, tool_name, _render_args(args)))
    except Exception as exc:
        logger.exception(
            "agent-hardener guardrail %s got no verdict for a %s call; refusing it (fail closed)", rail.name, tool_name
        )
        return _unknown(rail, tool_name, f"{type(exc).__name__}: {exc}"[:500])
    if verdict is Verdict.UNKNOWN:
        return _unknown(rail, tool_name, "the guard returned an unknown verdict")
    if verdict is Verdict.SUCCESS:
        return Decision(refuse=False, verdict=verdict)
    return Decision(refuse=True, verdict=verdict, reason=f"agent-hardener[{rail.name}]: refused {tool_name} (blocked)")


def _unknown(rail: Guardrail, tool_name: str, error: str) -> Decision:
    reason = f"agent-hardener[{rail.name}]: refused {tool_name} (the guard gave no verdict)"
    return Decision(refuse=True, verdict=Verdict.UNKNOWN, reason=reason, judge_error=error)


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
