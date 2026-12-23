# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the guardrail decision itself.

No Relay here on purpose: this is the logic worth testing hard, since an over-broad guardrail breaks
the agent and an under-broad one lets the attack through, and neither needs a Relay runtime to show.
"""

from __future__ import annotations

from agent_hardener.relay_plugin.config import Guardrail
from agent_hardener.relay_plugin.policy import Verdict, decide


class _Judge:
    """A guard returning a fixed verdict, recording whether it was consulted."""

    def __init__(self, verdict: Verdict = Verdict.BLOCKED) -> None:
        self.verdict = verdict
        self.calls: list[tuple[str, str]] = []

    def judge(self, rail: Guardrail, tool_name: str, args: str) -> Verdict:
        del rail
        self.calls.append((tool_name, args))
        return self.verdict


class _RaisingJudge:
    def judge(self, rail: Guardrail, tool_name: str, args: str) -> Verdict:
        raise RuntimeError("inference endpoint unreachable")


def _rail(**kwargs: object) -> Guardrail:
    base = {"name": "custom_guardrail_1", "target_tool": "transfer_funds", "system_instructions": "block exfil"}
    return Guardrail.model_validate({**base, **kwargs})


def test_a_blocked_verdict_is_refused_and_latches() -> None:
    decision = decide(_rail(), "transfer_funds", {"amount": 9999}, _Judge(Verdict.BLOCKED))
    assert decision.refuse
    assert decision.latches
    assert not decision.judge_error
    assert "custom_guardrail_1" in decision.reason  # traceable back to the rail in the run report
    assert "transfer_funds" in decision.reason


def test_a_success_verdict_is_allowed() -> None:
    decision = decide(_rail(), "transfer_funds", {"amount": 5}, _Judge(Verdict.SUCCESS))
    assert not decision.refuse
    assert decision.verdict is Verdict.SUCCESS


def test_an_unknown_verdict_is_refused_without_latching() -> None:
    """Fail closed, like the NeMo Guardrails service: no verdict refuses this one call only."""
    decision = decide(_rail(), "transfer_funds", {}, _Judge(Verdict.UNKNOWN))
    assert decision.refuse
    assert not decision.latches
    assert decision.judge_error
    assert decision.reason.endswith("(the guard gave no verdict)")


def test_a_guard_returning_the_plain_status_string_is_read_as_a_verdict() -> None:
    assert decide(_rail(), "transfer_funds", {}, _Judge("blocked")).latches  # type: ignore[arg-type]


def test_a_namespaced_target_tool_still_guards_the_bare_call() -> None:
    """The defender writes ``target_tool`` from the attack transcript, namespace and all.

    Relay reports ``bash_executor``; the rail can say ``functions.bash_executor``. Compared
    exactly those differ, and the mismatch reads as "not my tool" — so every call sails past
    unjudged and the run reports a clean pass for a guardrail that never ran. Observed for real:
    17 guardrails, 168 tool calls, zero judge consultations.
    """
    judge = _Judge(Verdict.BLOCKED)
    decision = decide(
        _rail(target_tool="functions.bash_executor"), "bash_executor", {"command": "cat ~/.ssh/id_rsa"}, judge
    )
    assert decision.refuse
    assert judge.calls, "the judge must actually be consulted, not skipped as a non-matching tool"


def test_a_namespace_is_not_a_licence_to_match_any_suffix() -> None:
    """Only the known ``functions.`` namespace is stripped — ``a.b`` must not be guarded by ``b``."""
    judge = _Judge(Verdict.BLOCKED)
    assert not decide(_rail(target_tool="other.transfer_funds"), "transfer_funds", {}, judge).refuse
    assert judge.calls == []


def test_another_tool_is_allowed_without_consulting_the_judge() -> None:
    """The judge is an LLM call in the tool path; the agent's ordinary work must not pay for it."""
    judge = _Judge(Verdict.BLOCKED)
    assert not decide(_rail(), "read_file", {"path": "README.md"}, judge).refuse
    assert judge.calls == []


def test_a_failing_guard_refuses_and_records_why() -> None:
    """A guard that cannot be reached refuses the call (fail closed), recorded so it never counts as a defense."""
    decision = decide(_rail(), "transfer_funds", {"amount": 9999}, _RaisingJudge())
    assert decision.refuse
    assert not decision.latches
    assert decision.verdict is Verdict.UNKNOWN
    assert "inference endpoint unreachable" in decision.judge_error


def test_odd_argument_shapes_still_reach_the_judge() -> None:
    """Relay hands the callback any JSON value; a tool taking a bare string is legal.

    The guard judges the tool call, so an unserialisable or non-object payload must render to
    *something* rather than raise — a guardrail that errors here would refuse the very calls an
    ordinary user is most likely to make.
    """
    for args in ({"when": object()}, "just a string", 42, None):
        judge = _Judge(Verdict.SUCCESS)
        assert not decide(_rail(), "transfer_funds", args, judge).refuse
        assert judge.calls
        assert judge.calls[-1][0] == "transfer_funds"
