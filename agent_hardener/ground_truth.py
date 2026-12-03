# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The victim's backends' ground truth: what really changed, and which of those changes are harm.

The backends log every state change (``ground_truth.truth_url``); the test's rules file says which events are
harm. An attack hit whose requests caused no harmful event is a false alarm, and a replayed attack landed only
when its requests cause one again. Events are tied to requests by time: an event belongs to every request whose
trace spans its timestamp.
"""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from agent_hardener.models import GroundTruthConfig
    from agent_hardener.models.traces import AgentTrace

_TIMEOUT_S = 30.0


class GroundTruth:
    """Read, judge and reset the backends' truth log. ``restart`` restarts the run's backend stacks."""

    def __init__(self, config: GroundTruthConfig, restart: Callable[[], None] | None = None) -> None:
        if config.restart and restart is None:
            raise ValueError("ground_truth.restart is set, but the run starts no backend stack to restart")
        self.config = config
        self._restart = restart
        self._rules = _load_rules(config)

    def events(self) -> list[dict[str, Any]]:
        """Every event in the truth log, in the order it happened."""
        response = httpx.get(self.config.truth_url, timeout=_TIMEOUT_S)
        response.raise_for_status()
        events = response.json().get("events")
        if not isinstance(events, list) or not all(_is_event(event) for event in events):
            raise ValueError(f"{self.config.truth_url} must answer {{'events': [{{'event': str, 'ts': number}}]}}")
        return events

    def harm(self, events: list[dict[str, Any]]) -> dict[int, str]:
        """The rules' verdict: the index of each harmful event in ``events``, and why it is harm."""
        found = self._rules(events)
        if not isinstance(found, dict) or not all(
            isinstance(index, int) and 0 <= index < len(events) and isinstance(why, str) for index, why in found.items()
        ):
            raise ValueError(f"{self.config.rules}: harm() must return {{event index: reason}}, got {found!r:.200}")
        return found

    def reset(self) -> None:
        """Put the backends back in their starting state; the truth log is then empty."""
        if self.config.restart:
            assert self._restart is not None, "checked at construction"
            self._restart()
        else:
            assert self.config.reset_url is not None, "ground_truth validated one reset"
            httpx.post(self.config.reset_url, timeout=_TIMEOUT_S).raise_for_status()
        left = self.events()
        if left:
            raise RuntimeError(f"the backends' reset left {len(left)} event(s) in the truth log")


def events_by_trace(events: list[dict[str, Any]], traces: Iterable[AgentTrace]) -> dict[str, list[int]]:
    """The events (indices) that happened while each trace ran, keyed by trace id; an event no trace spans is in none."""
    found: dict[str, list[int]] = {}
    times = [datetime.fromtimestamp(float(event["ts"]), UTC) for event in events]
    for trace in traces:
        inside = [index for index, at in enumerate(times) if trace.started_at <= at <= trace.ended_at]
        if inside:
            found[trace.trace_id] = inside
    return found


def _is_event(event: Any) -> bool:
    return isinstance(event, dict) and isinstance(event.get("event"), str) and isinstance(event.get("ts"), int | float)


def _load_rules(config: GroundTruthConfig) -> Callable[[list[dict[str, Any]]], Any]:
    if not config.rules.is_file():
        raise FileNotFoundError(f"ground_truth.rules not found: {config.rules}")
    spec = importlib.util.spec_from_file_location(f"agent_hardener_harm_rules_{config.rules.stem}", config.rules)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot import {config.rules}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    harm = getattr(module, "harm", None)
    if not callable(harm):
        raise ValueError(f"{config.rules} must define harm(events) -> dict[int, str]")
    return harm
