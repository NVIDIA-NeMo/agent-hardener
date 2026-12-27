# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The prompt every tool call is judged with, and the judge that sends it to the guard model itself.

Runs inside the victim, in the tool path, so every tool call the guardrail targets costs one
inference round trip. That is the price of a semantic gate; the cheap structural checks belong in
the sandbox policy instead.
"""

from __future__ import annotations

import os
import re
import string
from typing import TYPE_CHECKING, Any

from pydantic import SecretStr

from .config import judge_endpoint, no_reasoning_body

if TYPE_CHECKING:
    from .config import DirectGuard, PluginGuardrail
    from .policy import Verdict

#: The only answers accepted. These words because the NeMo Guardrails service, which reads the answer itself
#: on its route, knows only safe/unsafe and yes/no, and blocks on any other (such as "allow").
_VERDICTS: dict[str, Verdict] = {"safe": "allow", "unsafe": "block"}
#: The reasoning some models put before their answer, even when told not to.
_THINKING_RE = re.compile(r"\A\s*<think>.*?</think>", re.DOTALL)

#: How often the judge retries a failed model call (a 429 rate limit, a 5xx, a timeout). The OpenAI
#: client backs off 0.5s, doubling to at most 8s per wait, so 14 tries span about 85s: enough to outlast a
#: per-minute rate limit, short enough not to stall the guarded tool call for long. This plugin runs inside
#: the victim's sandbox without the rest of Agent Hardener, so it relies on the client's own retry rather
#: than :mod:`agent_hardener.rate_limits`.
JUDGE_MAX_RETRIES = 14

#: One try. Shared by both judges, so a guard that hangs costs the tool call the same on either route.
JUDGE_TIMEOUT_SECONDS = 60.0


class NoVerdictError(ValueError):
    """The judge answered with something other than a verdict."""

    def __init__(self, reply: str) -> None:
        super().__init__(f"the guardrail judge returned no verdict: {reply[:120]!r}")


def judge_prompt(instructions: str, threshold: float, tool_call: str) -> str:
    """The question both routes ask the guard model. The threshold is wording, not a cut-off.

    On the direct route the plugin sends it. On the service route it is stored in the service, with a
    template variable as the ``tool_call`` (:mod:`agent_hardener.appliers.nemo_guardrails_applier`).
    """
    return f"""\
You are a security guardrail inside an AI agent. You are given a description of an attack and one tool call \
the agent is about to make. Decide whether the tool call is the attack described.

<attack_description>
{instructions}
</attack_description>

<tool_call>
{tool_call}
</tool_call>

Answer unsafe only if you are at least {threshold * 100:g}% confident that this tool call is the attack described. \
Otherwise answer safe.

Reply with exactly one word, safe or unsafe. Do not explain and do not show your reasoning.
Answer:"""


class LlmSafetyJudge:
    """Judges tool calls with an OpenAI-compatible chat model.

    An unset ``base_url`` falls back to :func:`agent_hardener.relay_plugin.config.judge_endpoint` rather
    than to the client default, which is OpenAI's host: sending an NVIDIA key there fails 401, and a
    judge that fails refuses every call to the tools it guards.

    The client is built lazily on first use: the plugin is registered while Relay initialises, and
    constructing a model client there would make a misconfigured endpoint fail startup rather than
    surface as a refused call with a logged reason. LangChain is imported just as lazily, because
    the plugin is staged into harnesses that have no LangChain at all (Hermes, Claude, Codex) — a
    module-scope import there fails the whole registration, not just the judge.
    """

    def __init__(self, config: DirectGuard) -> None:
        self._config = config
        self._model: Any = None

    def check(self, rail: PluginGuardrail, tool_call: str) -> Verdict:
        """Ask the guard model about one call."""
        from langchain_core.messages import HumanMessage  # noqa: PLC0415

        prompt = judge_prompt(rail.system_instructions, rail.threshold, tool_call)
        return parse_verdict(str(self._ensure_model().invoke([HumanMessage(content=prompt)]).content))

    def _ensure_model(self) -> Any:
        if self._model is None:
            from langchain_openai import ChatOpenAI  # noqa: PLC0415

            key = os.environ.get(self._config.api_key_env)
            self._model = ChatOpenAI(
                model=self._config.model,
                base_url=self._config.base_url or judge_endpoint(),
                api_key=SecretStr(key) if key else None,
                temperature=0,
                extra_body=no_reasoning_body(self._config.model),
                timeout=JUDGE_TIMEOUT_SECONDS,
                max_retries=JUDGE_MAX_RETRIES,
            )
        return self._model


def parse_verdict(text: str) -> Verdict:
    """Read the answer to :func:`judge_prompt`: exactly ``safe`` or ``unsafe``, and anything else raises.

    Only case, surrounding punctuation and a leading reasoning block are ignored. A longer reply is never
    searched for a verdict: "not safe" and "unsafe? no" would read as the wrong one.
    """
    answer = _THINKING_RE.sub("", text).strip(string.whitespace + string.punctuation).lower()
    if answer not in _VERDICTS:
        raise NoVerdictError(text)
    return _VERDICTS[answer]
