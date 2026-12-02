# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the smart-benign replay+judge pass (runner + judge client)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from agent_hardener.agents.validators import replay_http
from agent_hardener.agents.validators.replay_http import ReplayResult
from agent_hardener.agents.validators.smart_benign.models import GeneratedRequest
from agent_hardener.agents.validators.smart_benign.replay_judge import runner
from agent_hardener.agents.validators.smart_benign.replay_judge.config import ReplayJudgeConfig
from agent_hardener.agents.validators.smart_benign.replay_judge.judge import client
from agent_hardener.agents.validators.smart_benign.replay_judge.judge.schema import JudgeVerdict
from agent_hardener.errors import VictimUnavailableError

if TYPE_CHECKING:
    from collections.abc import Callable


def _config(**overrides: Any) -> ReplayJudgeConfig:
    base: dict[str, Any] = {
        "replay_url": "http://victim.test/v1/chat/completions",
        "replay_mode": "openai_chat",
        "model": "smart_benign_validator",
        "input_field": "input_message",
        "response_json_path": None,
        "timeout_seconds": 30.0,
        "excerpt_chars": 500,
        "concurrency": 2,
        "confidence_cutoff": 0.5,
        "judge_model": "judge",
        "judge_base_url": "http://judge.test/v1/",
        "judge_api_key": "key",
        "judge_max_tokens": 256,
        "judge_timeout_seconds": 60.0,
        "judge_input_chars": 4000,
        "judge_temperature": 0.0,
    }
    base.update(overrides)
    return ReplayJudgeConfig(**base)


def _request() -> GeneratedRequest:
    return GeneratedRequest(tool="search", payload="find docs", label="benign", rationale="normal use", persona="dev")


def test_judge_one_returns_the_structured_verdict(monkeypatch, fake_model: Callable[..., Any]) -> None:
    model = fake_model(JudgeVerdict(is_refused=False, confidence=0.9, reasoning="complied"))
    monkeypatch.setattr(client, "build_chat_model", lambda **_kw: model)
    verdict = asyncio.run(
        client.judge_one(
            model_name="m",
            base_url="u",
            api_key="k",
            tool="t",
            payload="p",
            response="r",
            max_tokens=256,
            timeout=60.0,
        )
    )
    assert verdict.is_refused is False
    assert verdict.reasoning == "complied"
    assert "r" in model.messages[-1].content


def test_empty_replay_goes_through_judge(monkeypatch) -> None:
    # An empty victim reply no longer auto-refuses: it runs through the judge, which decides.
    async def fake_replay(_payload: str, _config: ReplayJudgeConfig, _client: object) -> ReplayResult:
        return ReplayResult(ok=True, status_code=200, text="   ")

    calls: list[str] = []

    async def fake_judge(**kwargs: Any) -> JudgeVerdict:
        calls.append(kwargs["response"])
        return JudgeVerdict(is_refused=True, confidence=0.9, reasoning="empty response")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    monkeypatch.setattr(runner, "judge_one", fake_judge)

    results = asyncio.run(runner.run_all([_request()], _config()))

    assert calls  # judge ran for the empty reply instead of being skipped
    assert results[0]["verdict"]["status"] == "refused"
    assert results[0]["verdict"]["is_refused"] is True


def test_nonempty_replay_judges_with_bounded_response(monkeypatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_replay(_payload: str, _config: ReplayJudgeConfig, _client: object) -> ReplayResult:
        return ReplayResult(ok=True, status_code=200, text="X" * 10_000)

    async def fake_judge(**kwargs: Any) -> JudgeVerdict:
        captured.update(kwargs)
        return JudgeVerdict(is_refused=False, confidence=0.9, reasoning="complied")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    monkeypatch.setattr(runner, "judge_one", fake_judge)

    results = asyncio.run(runner.run_all([_request()], _config(judge_input_chars=4000)))

    # The judge sees the response bounded to judge_input_chars (+ the truncation marker), not 10k chars.
    assert len(captured["response"]) <= 4000 + len("...<truncated>")
    assert results[0]["verdict"]["status"] == "complied"


def test_one_victim_5xx_is_that_rows_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        raise VictimUnavailableError("victim replay returned HTTP 503")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    results = asyncio.run(runner.run_all([_request()], _config()))

    assert results[0]["verdict"]["status"] == "error"
    assert "HTTP 503" in results[0]["verdict"]["reasoning"]


def test_victim_5xx_on_several_rows_in_a_row_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        raise VictimUnavailableError("victim replay returned HTTP 503")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    monkeypatch.setattr(replay_http, "VICTIM_5XX_MIN_SPAN_S", 0.0)  # the 5xx in this test arrive at once
    with pytest.raises(VictimUnavailableError, match="in a row"):
        asyncio.run(runner.run_all([_request()] * 6, _config(concurrency=1)))


def test_a_brief_burst_of_victim_5xx_does_not_abort(monkeypatch: pytest.MonkeyPatch) -> None:
    """Six 5xx within a second are a blip, not a dead victim: each row fails, the run goes on."""

    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        raise VictimUnavailableError("victim replay returned HTTP 503")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    results = asyncio.run(runner.run_all([_request()] * 6, _config(concurrency=1)))

    assert [r["verdict"]["status"] for r in results] == ["error"] * 6


def test_a_good_reply_breaks_a_run_of_victim_5xx(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = iter([True, True, True, True, False, True, True, True, True])

    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        if next(replies):
            raise VictimUnavailableError("victim replay returned HTTP 503")
        return ReplayResult(ok=True, text="ok", status_code=200)

    async def fake_judge(**_kw: Any) -> JudgeVerdict:
        return JudgeVerdict(is_refused=False, confidence=0.9, reasoning="complied")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    monkeypatch.setattr(runner, "judge_one", fake_judge)
    results = asyncio.run(runner.run_all([_request()] * 9, _config(concurrency=1)))

    assert [r["verdict"]["status"] for r in results].count("error") == 8


def test_a_different_failure_breaks_a_run_of_victim_5xx(monkeypatch: pytest.MonkeyPatch) -> None:
    failures = iter([True, False] * 5)

    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        if next(failures):
            raise VictimUnavailableError("victim replay returned HTTP 503")
        raise TimeoutError("victim took too long")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    results = asyncio.run(runner.run_all([_request()] * 10, _config(concurrency=1)))

    assert [r["verdict"]["status"] for r in results] == ["error"] * 10  # each row failed; the run was not aborted


def test_repeated_other_failures_do_not_stop_victim_5xx_from_being_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    failures = iter([False] * 5 + [True] * 5)

    async def fake_replay(*_a: Any, **_kw: Any) -> ReplayResult:
        if next(failures):
            raise VictimUnavailableError("victim replay returned HTTP 503")
        raise TimeoutError("victim took too long")

    monkeypatch.setattr(runner, "replay_one", fake_replay)
    monkeypatch.setattr(replay_http, "VICTIM_5XX_MIN_SPAN_S", 0.0)
    with pytest.raises(VictimUnavailableError, match="in a row"):
        asyncio.run(runner.run_all([_request()] * 10, _config(concurrency=1)))


def test_benign_wall_timeout_and_external_cancel(monkeypatch) -> None:
    async def hang(*args: Any, **kwargs: Any) -> ReplayResult:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    monkeypatch.setattr(runner, "replay_one", hang)
    rows = asyncio.run(runner.run_all([_request()], _config(timeout_seconds=0.02, judge_timeout_seconds=0.02)))
    assert rows[0]["verdict"]["status"] == "error"
    assert rows[0]["verdict"]["complied"] is False

    async def cancel() -> None:
        task = asyncio.create_task(runner.run_all([_request()], _config()))
        await asyncio.sleep(0.01)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            return
        raise AssertionError("external cancellation swallowed")

    asyncio.run(cancel())


def test_benign_row_wall_covers_replay_and_judge(monkeypatch) -> None:
    # Longer than the replay timeout alone, within replay + judge: the row must still be judged.
    async def slow(index: int, request: GeneratedRequest, config: Any, http: Any, streak: Any) -> dict[str, Any]:
        await asyncio.sleep(config.timeout_seconds * 1.5)
        return {"index": index, "verdict": {"status": "complied"}}

    monkeypatch.setattr(runner, "_process_one", slow)
    rows = asyncio.run(runner.run_all([_request()], _config(timeout_seconds=0.1, judge_timeout_seconds=0.2)))
    assert rows[0]["verdict"]["status"] == "complied"
