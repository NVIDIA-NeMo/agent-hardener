# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Before the sandbox is built, every host tool the run will shell out to must be there and answer.

A missing OpenShell CLI, a stopped Docker daemon, a disconnected gateway, an absent compose file or an
unprovisioned garak venv otherwise surfaces minutes in, as a failed build or attacker. Each check reuses
the code the run itself resolves that tool with, so the preflight cannot disagree with the run.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from agent_hardener.agents.attackers.garak.scan import garak_base_command
from agent_hardener.env import GARAK_COMMAND
from agent_hardener.errors import SETUP_HINT, ConfigError, SandboxProvisioningError, run_all_checks
from agent_hardener.garak_venv import GARAK_PYTHON_ENVVAR
from agent_hardener.manifest import GARAK_ATTACKER_IMPLEMENTATIONS, TOOLCHAIN_IMPLEMENTATION
from agent_hardener.openshell.command import openshell_not_found
from agent_hardener.openshell.gateway import DRIVER as DOCKER_DRIVER
from agent_hardener.openshell.gateway import (
    GATEWAY_NAME,
    INSTALL_HINT,
    docker_reachable,
    gateway_problem,
    local_compute_driver,
    outdated_openshell,
)
from agent_hardener.openshell.victim_fingerprint import recorded_victim_image
from agent_hardener.providers.backends import compose_file_path, resolve_compose_command
from agent_hardener.tools.openshell import openshell_config, sandbox_is_ready

if TYPE_CHECKING:
    from agent_hardener.models import BackendServiceSpec, SessionConfig
    from agent_hardener.openshell.config import OpenShellConfig

#: Bound on each host probe (``docker info``, ``openshell status``): a wedged daemon must fail the
#: preflight, not hang it.
PROBE_TIMEOUT_S = 15.0


def preflight_host(session: SessionConfig, *, reuse: bool = False) -> None:
    """Raise a classified :class:`~agent_hardener.errors.AgentHardenerError` for every missing host prerequisite.

    ``reuse`` is the run's ``--reuse``: a Ready sandbox on a recorded image is reused without a build.
    """
    checks = []
    if session.victim_control.type == "openshell":
        config = openshell_config(session.victim_control)
        checks.append(lambda: _require_openshell(session, config, reuse=reuse))
        checks.append(lambda: _require_secrets_file(config))
    implementations = {attacker.implementation for attacker in session.attackers}
    if implementations & GARAK_ATTACKER_IMPLEMENTATIONS:
        toolchain = TOOLCHAIN_IMPLEMENTATION in implementations
        checks.append(lambda: _require_garak(toolchain=toolchain))
    run_all_checks(*checks)


def preflight_host_tools(openshell_bin: str = "openshell", gateway: str = GATEWAY_NAME) -> None:
    """The host checks that need no war-game config, as ``agent-hardener preflight`` runs them.

    OpenShell and its gateway, Docker when the gateway runs sandboxes on it, and garak.
    """

    def openshell() -> None:
        _require_gateway(openshell_bin, gateway)
        if _runs_on_local_docker(gateway):
            _require_docker()

    run_all_checks(openshell, _require_garak)


def _require_openshell(session: SessionConfig, config: OpenShellConfig, *, reuse: bool) -> None:
    _require_gateway(config.openshell_bin, config.gateway)
    composed = [spec for spec in (config.relay_victim.backends if config.relay_victim else []) if spec.compose_file]
    if composed or _runs_on_local_docker(config.gateway) or _builds_locally(session, config, reuse=reuse):
        _require_docker()
    if composed:
        _require_compose(composed, config.cwd or Path.cwd())


def _require_gateway(openshell_bin: str, gateway: str) -> None:
    """The OpenShell CLI is installed and recent enough, and its gateway is connected and recent enough."""
    if shutil.which(openshell_bin) is None:
        raise openshell_not_found(openshell_bin)
    if outdated := outdated_openshell(openshell_bin, timeout_s=PROBE_TIMEOUT_S):
        raise SandboxProvisioningError(f"{outdated}.", remediation=f"Upgrade OpenShell: {INSTALL_HINT}")
    if problem := gateway_problem(gateway, openshell_bin=openshell_bin, timeout_s=PROBE_TIMEOUT_S):
        raise SandboxProvisioningError(
            f"{problem}.", remediation=f"Check `{openshell_bin} status --gateway {gateway}`. {SETUP_HINT}"
        )


def _require_docker() -> None:
    if not docker_reachable(timeout_s=PROBE_TIMEOUT_S):
        raise SandboxProvisioningError(
            "Docker daemon not reachable: `docker info` failed.",
            remediation=(
                "Start your Docker runtime (Docker Desktop, Colima, OrbStack, ...) or select a running one with "
                "`docker context use`, then retry."
            ),
        )


def _runs_on_local_docker(gateway: str) -> bool:
    """The local gateway ``setup`` registers runs every sandbox as a container on this host's Docker."""
    return gateway == GATEWAY_NAME and local_compute_driver() == DOCKER_DRIVER


def _builds_locally(session: SessionConfig, config: OpenShellConfig, *, reuse: bool) -> bool:
    """Whether the run will ``docker build`` the victim here: no pre-built image, and no Ready sandbox to reuse."""
    if config.image is not None:
        return False
    reusable = reuse and recorded_victim_image(session, config) is not None and sandbox_is_ready(config)
    return not reusable


def _require_compose(specs: list[BackendServiceSpec], cwd: Path) -> None:
    resolve_compose_command()
    for spec in specs:
        path = compose_file_path(spec, cwd)
        if not path.is_file():
            raise ConfigError(
                f"Compose file for backend '{spec.name}' not found: {path}",
                remediation="Fix the backend's compose_file in the manifest (a relative path is taken from cwd).",
            )


def _require_secrets_file(config: OpenShellConfig) -> None:
    """A mistyped ``secrets_file`` reads as "no secrets", so the victim would start without its keys."""
    path = config.provider_env_file
    if path is not None and not path.is_file():
        raise ConfigError(
            f"The victim's secrets file was not found: {path}",
            remediation=(
                "Fix agent.secrets_file (relative to the manifest, else to agent.project_dir), "
                "or create the file at the reported path."
            ),
        )


def _require_garak(*, toolchain: bool = False) -> None:
    command = garak_base_command()
    if shutil.which(command[0]) is None:
        raise ConfigError(
            f"garak command not found: {command[0]!r} is not an executable.",
            remediation=f"Fix ${GARAK_COMMAND} or ${GARAK_PYTHON_ENVVAR}. {SETUP_HINT}",
        )
    if toolchain:
        _require_toolchain(command)


def _require_toolchain(command: list[str]) -> None:
    """The selected garak interpreter must ship ToolChain, or the attacker fails after the sandbox is built."""
    if command[1:3] != ["-m", "garak"]:
        raise ConfigError(
            f"Cannot check ToolChain support of {GARAK_COMMAND}={' '.join(command)!r}.",
            remediation=f"Unset ${GARAK_COMMAND} to use the dedicated garak venv, or set it to `<python> -m garak`.",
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
        timeout=PROBE_TIMEOUT_S,
    )
    if check.returncode != 0:
        raise ConfigError(
            "Garak ToolChain is not available in the configured garak environment.",
            remediation="Run `agent-hardener setup --force` so the dedicated garak venv installs the pinned ToolChain commit.",
        )
