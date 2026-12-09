# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import sys
import types
from typing import TYPE_CHECKING, ClassVar

from agent_hardener.agents.attackers.agent_breaker import _garak_probe_worker as worker

if TYPE_CHECKING:
    import pytest


def test_the_worker_prints_the_probes_default_params_as_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Probe:
        DEFAULT_PARAMS: ClassVar[dict] = {"max_tools": 16, "red_team_model_config": {"max_tokens": 8192}}

    module = types.ModuleType("garak.probes.fake")
    module.Probe = Probe  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "garak.probes.fake", module)
    capsys.readouterr()
    worker.main("fake", "Probe")
    assert json.loads(capsys.readouterr().out) == Probe.DEFAULT_PARAMS
