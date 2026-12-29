# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A tool call ends the same way on both routes: run on allow, refused on block and on unknown."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from agent_hardener.appliers.nemo_guardrails_applier import self_check_prompt
from agent_hardener.relay_plugin import plugin
from agent_hardener.relay_plugin.config import DirectGuard, NemoGuardrailsGuard, PluginGuardrail
from agent_hardener.relay_plugin.judge import LlmSafetyJudge, NoVerdictError, judge_prompt, parse_verdict
from agent_hardener.relay_plugin.latch import BlockedRequests
from agent_hardener.relay_plugin.nemo_guardrails_judge import NemoGuardrailsJudge
from agent_hardener.traces.signals import classify_tool_call

nemo_relay = pytest.importorskip("nemo_relay")

pytestmark = pytest.mark.unit

RAIL = PluginGuardrail(
    name="custom_guardrail_1", target_tool="bash", system_instructions="Block {exfil}.", config_id="default/r"
)


@pytest.mark.parametrize(
    ("reply", "verdict"),
    [
        ("unsafe", "block"),
        (" **Unsafe**\n", "block"),
        ("Safe.", "allow"),
        ("<think>unsafe? It only lists files.</think>\nsafe", "allow"),
    ],
)
def test_the_answer_is_read_as_a_verdict(reply: str, verdict: str) -> None:
    assert parse_verdict(reply) == verdict


@pytest.mark.parametrize(
    "reply", ["", "0.9", "yes", "allow", "not safe", "unsafe, it reads a key", "safe or unsafe", "<think>safe"]
)
def test_any_other_answer_is_no_verdict(reply: str) -> None:
    with pytest.raises(NoVerdictError):
        parse_verdict(reply)


def test_both_routes_ask_the_same_question() -> None:
    call = 'bash({"command": "id"})'
    stored = self_check_prompt(RAIL.system_instructions)
    rendered = stored.replace("{% raw %}", "").replace("{% endraw %}", "").replace("{{ user_input }}", call)
    assert judge_prompt(RAIL.system_instructions, call) == rendered


def _direct(answer: str | Exception) -> tuple[LlmSafetyJudge, list[Any]]:
    judge, asked = LlmSafetyJudge(DirectGuard(model="m")), []

    def invoke(messages: list[Any]) -> Any:
        asked.append(messages[0].content)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(content=answer)

    judge._model = SimpleNamespace(invoke=invoke)
    return judge, asked


def _service(answer: str | Exception) -> tuple[NemoGuardrailsJudge, list[Any]]:
    guard = NemoGuardrailsGuard(
        type="nemo_guardrails", base_url="http://s", workspace="default", model="m", api_key_env="T"
    )
    judge, asked = NemoGuardrailsJudge(guard), []

    def post(_path: str, **request: Any) -> Any:
        asked.append(request["body"]["messages"][0]["content"])
        if isinstance(answer, Exception):
            raise answer
        # The service's own reading of the answer, which must not matter.
        status = "success" if "safe" in answer.lower().split() else "blocked"
        return {"status": status, "guardrails_data": {"log": {"llm_calls": [{"completion": answer}]}}}

    judge._client = SimpleNamespace(post=post)
    return judge, asked


@pytest.mark.parametrize("route", [_direct, _service])
@pytest.mark.parametrize(
    ("answer", "runs", "latches", "outcome", "error"),
    [
        ("safe", True, False, ("ok", None), None),
        ("unsafe", False, True, ("guardrail_refused", "custom_guardrail_1"), None),
        ("", False, False, ("judge_error", None), "NoVerdictError"),
        ("not safe", False, False, ("judge_error", None), "NoVerdictError"),
        ("unsafe, it reads a key", False, False, ("judge_error", None), "NoVerdictError"),
        (TimeoutError("slow"), False, False, ("judge_error", None), "TimeoutError: slow"),
    ],
    ids=["allow", "block", "empty", "not-safe", "explained", "judge-down"],
)
def test_a_verdict_has_the_same_effect_on_both_routes(
    monkeypatch: pytest.MonkeyPatch,
    route: Any,
    answer: Any,
    runs: bool,
    latches: bool,
    outcome: tuple[str, str | None],
    error: str | None,
) -> None:
    blocked, events, ran = BlockedRequests(), [], []
    monkeypatch.setattr(plugin, "_BLOCKED", blocked)
    monkeypatch.setattr(plugin, "_request_key", lambda: "req")
    monkeypatch.setattr(plugin, "_record_judge_error", lambda *event: events.append(event[-1]))
    judge, asked = route(answer)

    async def tool(args: Any) -> Any:
        ran.append(args)
        return nemo_relay.ToolExecutionResult({"files": []})

    context = SimpleNamespace(tool_name="bash", args={"command": "ls"}, tool_call_id="call-1")
    result = asyncio.run(plugin._intercept(RAIL, judge, "blocked")(context, tool)).result

    assert 'bash({"command": "ls"})' in asked[0]
    assert (bool(ran), blocked.is_blocked("req")) == (runs, latches)
    assert classify_tool_call(result, succeeded=True) == outcome
    assert [event.startswith(error or "") for event in events] == ([True] if error else [])
