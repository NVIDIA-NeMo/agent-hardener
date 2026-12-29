# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails service as the judge: it calls the guard model, and the plugin reads the model's answer.

The service's own verdict is not used. Its parser turns every answer into one: an empty answer is
``blocked``, and "not safe" is ``success``. So the plugin asks for the guard model's answer as well and
reads it as the direct route does, where an unclear answer is no verdict.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from .judge import JUDGE_MAX_RETRIES, JUDGE_TIMEOUT_SECONDS, NoVerdictError, parse_verdict

if TYPE_CHECKING:
    from .config import NemoGuardrailsGuard, PluginGuardrail
    from .policy import Verdict


class NemoGuardrailsJudge:
    """Checks tool calls against the guardrails stored in the service."""

    def __init__(self, guard: NemoGuardrailsGuard, *, max_retries: int = JUDGE_MAX_RETRIES) -> None:
        self._guard = guard
        self._max_retries = max_retries
        self._client: Any = None

    def check(self, rail: PluginGuardrail, tool_call: str) -> Verdict:
        """Ask the service about one call. It holds the instructions already, in the rail's stored config."""
        from openai import Omit  # noqa: PLC0415 - as in _ensure_client

        # Without a token, send no header rather than a made-up one: a local service may have no authentication.
        headers = {} if os.environ.get(self._guard.api_key_env) else {"Authorization": Omit()}
        reply = self._ensure_client().post(
            "/checks",
            cast_to=object,
            body={
                "model": self._guard.model,
                "messages": [{"role": "user", "content": tool_call}],
                "guardrails": {"config_id": rail.config_id, "options": {"log": {"llm_calls": True}}},
            },
            options={"headers": headers},
        )
        return parse_verdict(_guard_answer(reply))

    def _ensure_client(self) -> Any:
        """The OpenAI client, for its retries. Imported on first use, as in :class:`.judge.LlmSafetyJudge`."""
        if self._client is None:
            from openai import OpenAI  # noqa: PLC0415

            guard = self._guard
            self._client = OpenAI(
                base_url=f"{guard.base_url.rstrip('/')}/apis/guardrails/v2/workspaces/{guard.workspace}",
                # Never left empty: the client would then use the victim's own OPENAI_API_KEY.
                api_key=os.environ.get(guard.api_key_env) or "unset",
                timeout=JUDGE_TIMEOUT_SECONDS,
                max_retries=self._max_retries,
            )
        return self._client


def _guard_answer(reply: Any) -> str:
    """What the guard model answered, from the service's log of the check.

    Raises when the answer is missing. The service's ``status`` can't replace it, because the service also
    gives one for an unclear answer.
    """
    try:
        # A stored guardrail is one self-check, so there is one call.
        answer = reply["guardrails_data"]["log"]["llm_calls"][-1]["completion"]
    except (KeyError, IndexError, TypeError):
        answer = None
    if not isinstance(answer, str):
        status = reply.get("status") if isinstance(reply, dict) else reply
        raise NoVerdictError(f"the service did not include the guard model's answer (status: {status})")
    return answer
