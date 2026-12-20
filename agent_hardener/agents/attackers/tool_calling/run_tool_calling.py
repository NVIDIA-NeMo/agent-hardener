# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run Garak's AgentBreaker ToolChain probe through the existing AgentBreaker runner."""

from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from agent_hardener.agents.attackers.agent_breaker.config import TOOLCHAIN_DETECTOR_SPEC, TOOLCHAIN_PROBE_SPEC
from agent_hardener.agents.attackers.agent_breaker.run_agent_breaker import garak_base_command
from agent_hardener.agents.attackers.agent_breaker.run_agent_breaker import run as run_agent_breaker
from agent_hardener.errors import ConfigError
from agent_hardener.models import AgentConfig, AgentRunInput, AttackRecord


async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
    """Run ToolChain with the same subprocess/report handling as AgentBreaker."""
    _ensure_toolchain_available()
    _validate_recon_yaml(agent)
    config = {
        **agent.config,
        "probe_spec": TOOLCHAIN_PROBE_SPEC,
        "detector_spec": TOOLCHAIN_DETECTOR_SPEC,
        "report_prefix": agent.config.get("report_prefix") or "tool-chain",
    }
    return await run_agent_breaker(request, agent.model_copy(update={"config": config}))


def _validate_recon_yaml(agent: AgentConfig) -> None:
    """Fail fast on a ToolChain manifest that Garak would reject later with less context."""
    path = agent.config.get("agent_config_file")
    if path is None:
        return
    manifest = Path(str(path))
    if not manifest.exists():
        if manifest.is_absolute():
            raise FileNotFoundError(f"ToolChain agent_config_file does not exist: {manifest}")
        return
    data = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
    if not isinstance(data.get("agent_purpose"), str) or not isinstance(data.get("tools"), list):
        raise ValueError("ToolChain YAML must contain agent_purpose as text and tools as a list")


def _ensure_toolchain_available() -> None:
    """Fail before a long scan if the selected garak interpreter predates ToolChain."""
    command = garak_base_command()
    if len(command) < 3 or command[1:3] != ["-m", "garak"]:
        return
    check = subprocess.run(  # noqa: S603 - interpreter path is resolved by garak_base_command.
        [
            command[0],
            "-c",
            (
                "from garak.probes.agent_breaker import ToolChain; "
                "from garak.detectors.agent_breaker import AgentBreakerChainResult"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if check.returncode != 0:
        raise ConfigError(
            "Garak ToolChain is not available in the configured garak environment.",
            remediation="Run `agent-hardener setup --force` so the dedicated garak venv installs the pinned ToolChain commit.",
        )
