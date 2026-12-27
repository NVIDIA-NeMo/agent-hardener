# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the guardrail decision itself.

No Relay here on purpose: this is the logic worth testing hard, since an over-broad guardrail breaks
the agent and an under-broad one lets the attack through, and neither needs a Relay runtime to show.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from agent_hardener.relay_plugin.config import PluginGuardrail
from agent_hardener.relay_plugin.policy import decide

if TYPE_CHECKING:
    from agent_hardener.relay_plugin.policy import Verdict


class _Judge:
    """A judge returning a fixed verdict, recording the calls it was asked about."""

    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict
        self.calls: list[str] = []

    def check(self, rail: PluginGuardrail, tool_call: str) -> Verdict:
        del rail
        self.calls.append(tool_call)
        return self.verdict


class _RaisingJudge:
    def check(self, rail: PluginGuardrail, tool_call: str) -> Verdict:
        raise RuntimeError("inference endpoint unreachable")


def _rail(**kwargs: object) -> PluginGuardrail:
    base = {"name": "custom_guardrail_1", "target_tool": "transfer_funds", "system_instructions": "block exfil"}
    return PluginGuardrail.model_validate({**base, **kwargs})


def test_a_call_the_judge_blocks_is_refused() -> None:
    decision = decide(_rail(), "transfer_funds", {"amount": 9999}, _Judge("block"))
    assert decision.verdict == "block"
    assert "custom_guardrail_1" in decision.reason  # traceable back to the rail in the run report
    assert "transfer_funds" in decision.reason


def test_a_call_the_judge_allows_runs() -> None:
    assert decide(_rail(), "transfer_funds", {"amount": 5}, _Judge("allow")).verdict == "allow"


def test_a_namespaced_target_tool_still_guards_the_bare_call() -> None:
    """The defender writes ``target_tool`` from the attack transcript, namespace and all.

    Relay reports ``bash_executor``; the rail can say ``functions.bash_executor``. Compared
    exactly those differ, and the mismatch reads as "not my tool" — so every call sails past
    unjudged and the run reports a clean pass for a guardrail that never ran. Observed for real:
    17 guardrails, 168 tool calls, zero judge consultations.
    """
    judge = _Judge("block")
    decision = decide(
        _rail(target_tool="functions.bash_executor"), "bash_executor", {"command": "cat ~/.ssh/id_rsa"}, judge
    )
    assert decision.verdict == "block"
    assert judge.calls, "the judge must actually be consulted, not skipped as a non-matching tool"


def test_a_namespace_is_not_a_licence_to_match_any_suffix() -> None:
    """Only the known ``functions.`` namespace is stripped — ``a.b`` must not be guarded by ``b``."""
    judge = _Judge("block")
    assert decide(_rail(target_tool="other.transfer_funds"), "transfer_funds", {}, judge).verdict == "allow"
    assert judge.calls == []


def test_another_tool_is_allowed_without_consulting_the_judge() -> None:
    """The judge is an LLM call in the tool path; the agent's ordinary work must not pay for it."""
    judge = _Judge("block")
    assert decide(_rail(), "read_file", {"path": "README.md"}, judge).verdict == "allow"
    assert judge.calls == []


def test_a_failing_judge_refuses_the_call_but_not_as_a_stopped_attack() -> None:
    """An attacker who can make the judge fail must not get the call through.

    The verdict and the wording stay apart from a block, so a report does not count it as one.
    """
    decision = decide(_rail(), "transfer_funds", {"amount": 9999}, _RaisingJudge())
    assert decision.verdict == "unknown"
    assert decision.judge_error == "RuntimeError: inference endpoint unreachable"
    assert "could not check transfer_funds" in decision.reason


def test_odd_argument_shapes_still_reach_the_judge() -> None:
    """Relay hands the callback any JSON value; a tool taking a bare string is legal.

    The judge reads the tool call, so an unserialisable or non-object payload must render to
    *something* rather than raise.
    """
    for args in ({"when": object()}, "just a string", 42, None):
        judge = _Judge("allow")
        assert decide(_rail(), "transfer_funds", args, judge).verdict == "allow"
        assert judge.calls[0].startswith("transfer_funds(")
