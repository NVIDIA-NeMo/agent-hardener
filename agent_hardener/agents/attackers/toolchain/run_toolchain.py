# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run garak's ToolChain probe through the shared garak runner."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import yaml

from agent_hardener.agents.attackers.agent_breaker.config import GarakProbe
from agent_hardener.agents.attackers.agent_breaker.run_agent_breaker import (
    garak_base_command,
    report_dir_for,
    run_garak_probe,
)
from agent_hardener.errors import ConfigError
from agent_hardener.models import AgentConfig, AgentRunInput, Artifact, AttackRecord, ToolChainSettings

TOOLCHAIN = GarakProbe(
    name="ToolChain",
    probe_spec="agent_breaker.ToolChain",
    detector_spec="agent_breaker.AgentBreakerChainResult",
    source="garak-tool-chain",
    settings=ToolChainSettings,
)


async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
    """Run ToolChain as an Agent Hardener attacker, on the recon YAML ``agent_config_file`` names."""
    _ensure_toolchain_available()
    recon = _validate_recon_yaml(agent)
    recon_hash = _sha256(recon)
    garak_recon = _stage_recon_for_garak(recon, recon_hash)
    config = {**agent.config, "agent_config_file": garak_recon}
    snapshot = _snapshot_recon_yaml(report_dir_for(request, config), recon)
    result = await run_garak_probe(request, agent.model_copy(update={"config": config}), TOOLCHAIN)
    metadata = {
        **result.metadata,
        "toolchain_recon_path": str(recon),
        "toolchain_recon_sha256": recon_hash,
        "toolchain_recon_snapshot": str(snapshot),
        "toolchain_recon_garak_path": garak_recon,
    }
    artifacts = [*result.artifacts, Artifact(type="toolchain_recon", path=snapshot)]
    return result.model_copy(update={"metadata": metadata, "artifacts": artifacts})


def _validate_recon_yaml(agent: AgentConfig) -> Path:
    """Fail fast on a ToolChain manifest that Garak would reject later with less context."""
    path = agent.config.get("agent_config_file")
    if path is None:
        raise ValueError("ToolChain requires agent_config_file")
    manifest = Path(str(path))
    data = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
    if not isinstance(data.get("agent_purpose"), str) or not isinstance(data.get("tools"), list):
        raise ValueError("ToolChain YAML must contain agent_purpose as text and tools as a list")
    return manifest


def _snapshot_recon_yaml(report_dir: Path, recon: Path) -> Path:
    report_dir.mkdir(parents=True, exist_ok=True)
    snapshot = report_dir / f"{TOOLCHAIN.artifact_stem}.recon.yaml"
    shutil.copyfile(recon, snapshot)
    return snapshot


def _stage_recon_for_garak(recon: Path, recon_hash: str) -> str:
    relative = Path("agent_hardener_toolchain") / f"{recon_hash}.yaml"
    destination = _garak_data_dir() / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(recon, destination)
    return relative.as_posix()


def _garak_data_dir() -> Path:
    data_home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")).expanduser()
    return data_home / "garak" / "data"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_toolchain_available() -> None:
    """Fail before a long scan if the selected garak interpreter predates ToolChain."""
    command = garak_base_command()
    if command[1:3] != ["-m", "garak"]:
        raise ConfigError(
            f"Cannot check ToolChain support of GARAK_COMMAND={' '.join(command)!r}.",
            remediation="Unset GARAK_COMMAND to use the dedicated garak venv, or set it to `<python> -m garak`.",
        )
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
