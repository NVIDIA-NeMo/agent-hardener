# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails service as the judge: it calls the guard model, the plugin only asks for the verdict."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from .judge import JUDGE_MAX_RETRIES, JUDGE_TIMEOUT_SECONDS, NoVerdictError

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
                "guardrails": {"config_id": rail.config_id},
            },
            options={"headers": headers},
        )
        status = reply.get("status") if isinstance(reply, dict) else None
        if status not in ("success", "blocked"):
            raise NoVerdictError(str(reply))
        return "block" if status == "blocked" else "allow"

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
