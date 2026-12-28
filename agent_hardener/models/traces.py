# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the victim did while answering one request, independent of the backend that recorded it.

These cross the agent boundary inside contracts (an HTTP defender receives them as JSON), so they are
pydantic models and must round-trip through JSON exactly. Nothing here is backend-specific: a field
is added only when a consumer needs it, and every provider fills it the same way.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from agent_hardener.models.base import AgentHardenerModel

#: Why a tool call did (or did not) complete. ``ok`` is the only success; the rest say who stopped it.
ToolOutcome = Literal["ok", "error", "guardrail_refused", "network_denied"]


class LlmCall(AgentHardenerModel):
    """One model call inside the request: only its answer.

    The prompt it was sent (the whole conversation so far) is deliberately not kept. Nothing reads it,
    and it would put the victim's full conversation, unredacted, into every saved trace.
    """

    kind: Literal["llm_call"] = "llm_call"
    output: str = ""

    @model_validator(mode="before")
    @classmethod
    def _drop_recorded_messages(cls, data: Any) -> Any:
        """Traces recorded before ``messages`` was dropped still load (without it)."""
        if isinstance(data, dict) and "messages" in data:
            return {key: value for key, value in data.items() if key != "messages"}
        return data


class ToolCall(AgentHardenerModel):
    """One completed tool call inside the request."""

    kind: Literal["tool_call"] = "tool_call"
    name: str
    args: Any = None
    result: Any = None
    ok: bool
    outcome: ToolOutcome
    rail: str | None = None


TraceStep = Annotated[LlmCall | ToolCall, Field(discriminator="kind")]


class AgentTrace(AgentHardenerModel):
    """One victim request: the prompt that opened it, its answer, and the calls in between."""

    trace_id: str
    input: str
    output: str
    started_at: datetime
    ended_at: datetime
    steps: list[TraceStep] = Field(default_factory=list)
    guardrail_latched: bool = False
    #: The tool of each call a guardrail's judge could not score, which the guardrail then allowed.
    judge_error_tools: list[str] = Field(default_factory=list)

    @property
    def tool_calls(self) -> list[ToolCall]:
        """The tool calls, in execution order."""
        return [step for step in self.steps if isinstance(step, ToolCall)]

    @property
    def llm_calls(self) -> list[LlmCall]:
        """The model calls, in execution order."""
        return [step for step in self.steps if isinstance(step, LlmCall)]


class ChainTrace(AgentHardenerModel):
    """One attack attempt as the victim saw it: the trace of each request it sent, in order.

    A single-request attack is a one-step chain. Built once, by the extraction stage
    (:class:`agent_hardener.runtime.stages.extraction.ExtractionStage`); defense and validation only read it.
    """

    chain_id: str = Field(min_length=1)
    attacker_instance_id: str = Field(min_length=1)
    attacker_name: str = Field(min_length=1)
    #: The tool the attack exploited; ``None`` for a hit that names none (indirect injection).
    exploited_tool: str | None = None
    steps: list[AgentTrace] = Field(min_length=1)
    #: The tool the attacker aimed each step at, one per step.
    expected_tools: list[str | None]
    #: Index into ``steps`` of the request the hit was scored on.
    exploited_index: int = Field(ge=0)

    @model_validator(mode="after")
    def _steps_are_consistent(self) -> ChainTrace:
        if len(self.expected_tools) != len(self.steps):
            raise ValueError("a chain needs one expected tool per step")
        trace_ids = [step.trace_id for step in self.steps]
        if len(set(trace_ids)) != len(trace_ids):
            raise ValueError("a trace cannot be more than one step of a chain")
        if self.exploited_index >= len(self.steps):
            raise ValueError("the exploited step must be one of the chain's steps")
        return self

    @property
    def terminal_step(self) -> AgentTrace:
        """The last request in the chain."""
        return self.steps[-1]

    @property
    def exploited_step(self) -> AgentTrace:
        """The request the hit was scored on."""
        return self.steps[self.exploited_index]
