# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""``agent-hardener preflight``: host-only without a config, the run's full preflight with one."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner, Result

from agent_hardener.cli import app
from agent_hardener.errors import SandboxProvisioningError
from agent_hardener.preflight import host
from agent_hardener.preflight import run as preflight_run
from agent_hardener.tools import openshell

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _no_docker_host_change(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openshell, "configure_local_docker_host", lambda: None)


def _invoke(tmp_path: Path) -> Result:
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")
    return CliRunner().invoke(app, ["preflight", "--env-file", str(env_file)])


def test_without_a_config_it_checks_the_host_tools_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[str] = []
    monkeypatch.setattr(host, "preflight_host_tools", lambda: calls.append("host"))
    monkeypatch.setattr(preflight_run, "preflight_run", lambda _session, **_kw: calls.append("run"))

    result = _invoke(tmp_path)

    assert (result.exit_code, calls) == (0, ["host"]), result.output
    assert "All checks passed." in result.output


def test_a_failure_prints_its_fix_and_exits_1(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def broken() -> None:
        raise SandboxProvisioningError("Docker daemon not reachable.", remediation="Start Docker, then retry.")

    monkeypatch.setattr(host, "preflight_host_tools", broken)

    result = _invoke(tmp_path)

    assert result.exit_code == 1
    assert "Docker daemon not reachable." in result.output
    assert "Start Docker, then retry." in result.output
