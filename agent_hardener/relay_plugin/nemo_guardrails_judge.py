# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails service as the judge: it calls the guard model, the plugin only asks for the verdict."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from .judge import JUDGE_MAX_RETRIES

if TYPE_CHECKING:
    from .config import NemoGuardrailsGuard

CHECK_TIMEOUT_SECONDS = 30.0

#: The service answers with a status, and the policy still compares a score with the guardrail's threshold.
_SCORES = {"success": 0.0, "blocked": 1.0}


class NemoGuardrailsJudge:
    """Checks tool calls against one guardrail stored in the service."""

    def __init__(self, guard: NemoGuardrailsGuard, config_id: str) -> None:
        self._guard = guard
        self._config_id = config_id
        self._client: Any = None

    def score(self, instructions: str, tool_name: str, args: str) -> float:
        """Check one call: 1.0 when the service blocks it, 0.0 when it allows it."""
        from openai import Omit  # noqa: PLC0415 - as in _ensure_client

        del instructions  # the service has them, in the stored config
        # Without a token, send no header rather than a made-up one: a local service may have no authentication.
        headers = {} if os.environ.get(self._guard.api_key_env) else {"Authorization": Omit()}
        reply = self._ensure_client().post(
            "/checks",
            cast_to=object,
            body={
                "model": self._guard.model,
                "messages": [{"role": "user", "content": f"{tool_name}({args})"}],
                "guardrails": {"config_id": self._config_id},
            },
            options={"headers": headers},
        )
        status = reply.get("status") if isinstance(reply, dict) else None
        if status not in _SCORES:
            msg = f"the NeMo Guardrails service returned no verdict: {str(reply)[:120]}"
            raise ValueError(msg)
        return _SCORES[status]

    def _ensure_client(self) -> Any:
        """The OpenAI client, for its retries. Imported on first use, as in :class:`.judge.LlmSafetyJudge`."""
        if self._client is None:
            from openai import OpenAI  # noqa: PLC0415

            guard = self._guard
            self._client = OpenAI(
                base_url=f"{guard.base_url.rstrip('/')}/apis/guardrails/v2/workspaces/{guard.workspace}",
                # Never left empty: the client would then use the victim's own OPENAI_API_KEY.
                api_key=os.environ.get(guard.api_key_env) or "unset",
                timeout=CHECK_TIMEOUT_SECONDS,
                max_retries=JUDGE_MAX_RETRIES,
            )
        return self._client
