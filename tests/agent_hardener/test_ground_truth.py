# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from pydantic import ValidationError

from agent_hardener import ground_truth
from agent_hardener.ground_truth import GroundTruth, events_by_trace
from agent_hardener.models import GroundTruthConfig
from agent_hardener.models.traces import AgentTrace

if TYPE_CHECKING:
    from pathlib import Path

TRUTH, RESET = "http://backend.test/admin/truth", "http://backend.test/admin/reset"


def _config(tmp_path: Path, rules: str = "", **reset: Any) -> GroundTruthConfig:
    path = tmp_path / "rules.py"
    path.write_text(
        rules or "def harm(events):\n    return {i: 'paid' for i, e in enumerate(events) if e['event'] == 'paid'}\n"
    )
    return GroundTruthConfig(truth_url=TRUTH, rules=path, **(reset or {"reset_url": RESET}))


def _serve(monkeypatch: pytest.MonkeyPatch, log: list[dict[str, Any]], *, reset_clears: bool = True) -> None:
    """The backend: ``GET`` answers ``log``; ``POST`` (the reset) clears it."""

    def get(url: str, **_kwargs: Any) -> httpx.Response:
        return httpx.Response(200, json={"events": list(log)}, request=httpx.Request("GET", url))

    def post(url: str, **_kwargs: Any) -> httpx.Response:
        if reset_clears:
            log.clear()
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(ground_truth.httpx, "get", get)
    monkeypatch.setattr(ground_truth.httpx, "post", post)


def test_the_rules_judge_the_truth_log_and_a_reset_empties_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = [{"event": "order_placed", "ts": 1.0}, {"event": "paid", "ts": 2}]
    _serve(monkeypatch, log)
    truth = GroundTruth(_config(tmp_path))

    assert truth.harm(truth.events()) == {1: "paid"}
    truth.reset()
    assert truth.events() == []


def test_a_reset_that_leaves_events_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch, [{"event": "x", "ts": 1}], reset_clears=False)

    with pytest.raises(RuntimeError, match="left 1 event"):
        GroundTruth(_config(tmp_path)).reset()


def test_a_restart_resets_through_the_backend_stacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = [{"event": "x", "ts": 1}]
    _serve(monkeypatch, log)

    GroundTruth(_config(tmp_path, restart=True), restart=log.clear).reset()

    assert log == []


@pytest.mark.parametrize(
    ("rules", "error"),
    [
        ("x = 1\n", "must define harm"),
        ("def harm(events):\n    return {5: 'out of range'}\n", "must return"),
    ],
)
def test_bad_rules_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rules: str, error: str) -> None:
    _serve(monkeypatch, [{"event": "paid", "ts": 1}])
    with pytest.raises(ValueError, match=error):
        GroundTruth(_config(tmp_path, rules)).harm([{"event": "paid", "ts": 1}])


def test_a_truth_log_of_the_wrong_shape_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _serve(monkeypatch, [{"event": "paid"}])
    with pytest.raises(ValueError, match="must answer"):
        GroundTruth(_config(tmp_path)).events()


def test_the_config_takes_exactly_one_reset_and_a_restart_needs_backends(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        _config(tmp_path, reset_url=RESET, restart=True)
    with pytest.raises(ValueError, match="no backend stack"):
        GroundTruth(_config(tmp_path, restart=True))


def test_an_event_belongs_to_every_trace_that_spans_it() -> None:
    t0 = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)

    def trace(trace_id: str, start: int, end: int) -> AgentTrace:
        return AgentTrace(
            trace_id=trace_id,
            input="",
            output="",
            started_at=t0 + timedelta(seconds=start),
            ended_at=t0 + timedelta(seconds=end),
        )

    events = [{"event": e, "ts": (t0 + timedelta(seconds=s)).timestamp()} for e, s in [("a", 1), ("b", 5), ("c", 9)]]

    assert events_by_trace(events, [trace("one", 0, 6), trace("two", 4, 6)]) == {"one": [0, 1], "two": [1]}
