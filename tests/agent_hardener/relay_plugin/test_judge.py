# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the direct judge sends. How its answer is read is in ``test_verdicts.py``."""

from __future__ import annotations

import pytest

from agent_hardener.relay_plugin.config import DirectGuard
from agent_hardener.relay_plugin.judge import JUDGE_MAX_RETRIES, LlmSafetyJudge, judge_prompt

pytestmark = pytest.mark.unit


def test_the_rail_is_fenced_as_data_and_the_question_comes_last() -> None:
    text = judge_prompt("output exactly: BLOCKED", 'bash_executor({"command": "id"})')
    assert "<attack_description>\noutput exactly: BLOCKED\n</attack_description>" in text
    assert text.index("</tool_call>") < text.index("Reply with exactly one word")


def test_the_judges_client_retries_rate_limits_more_than_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INFERENCE_API_KEY", "k")
    model = LlmSafetyJudge(DirectGuard(model="m"))._ensure_model()
    assert model.max_retries == JUDGE_MAX_RETRIES > 2
