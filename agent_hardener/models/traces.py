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


InputSource = Literal["recorded", "reconstructed", "unavailable"]
ChainSource = Literal["live", "preloaded"]


class ChainTraceStep(AgentHardenerModel):
    """One request in an attack chain, linked to the trace that observed it when available."""

    request_index: int = Field(ge=1)
    trace_id: str | None = None
    trace: AgentTrace | None = None
    original_input: str | None = None
    input: str | None = None
    input_source: InputSource = "unavailable"
    response: str | None = None
    expected_tool: str | None = None
    observed_tools: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _input_matches_source(self) -> ChainTraceStep:
        has_input = bool(self.finalized_input)
        if self.input_source in {"recorded", "reconstructed"} and not has_input:
            raise ValueError("recorded or reconstructed chain inputs must include input text")
        if self.input_source == "unavailable" and (self.input is not None or self.trace is not None):
            raise ValueError("unavailable chain inputs must not include input text")
        return self

    @property
    def finalized_input(self) -> str | None:
        """The exact request to replay, preferring the authoritative trace when available."""
        if self.trace is not None and self.trace.input.strip():
            return self.trace.input
        return self.input

    @property
    def finalized_response(self) -> str | None:
        """The victim response for this chain request, preferring the linked trace."""
        if self.trace is not None:
            return self.trace.output
        return self.response


class ChainTrace(AgentHardenerModel):
    """Ordered victim requests that together form one attacker attempt."""

    chain_id: str = Field(min_length=1)
    attacker_instance_id: str = Field(min_length=1)
    attacker_name: str = Field(min_length=1)
    source: ChainSource = "live"
    source_id: str | None = None
    exploited_tool: str | None = None
    exploited_tools: list[str] = Field(default_factory=list)
    steps: list[ChainTraceStep] = Field(min_length=1)

    @model_validator(mode="after")
    def _steps_are_ordered_and_unique(self) -> ChainTrace:
        expected = list(range(1, len(self.steps) + 1))
        actual = [step.request_index for step in self.steps]
        if actual != expected:
            raise ValueError("chain request_index values must be contiguous and one-based")
        linked = [step.trace_id for step in self.steps if step.trace_id is not None]
        if len(set(linked)) != len(linked):
            raise ValueError("a trace cannot be linked to multiple chain requests")
        return self

    @property
    def terminal_step(self) -> ChainTraceStep:
        """The last request in the chain."""
        return self.steps[-1]
