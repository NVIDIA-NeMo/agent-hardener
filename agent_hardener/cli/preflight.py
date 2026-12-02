# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``preflight`` command: the run's own pre-build checks, on demand (e.g. for a host health check)."""

from __future__ import annotations

from pathlib import Path

import typer

from agent_hardener.cli._app import ENV_FILE_OPTION, app, load_cli_env_file
from agent_hardener.cli._errors import cli_error_boundary
from agent_hardener.display.console import ok


@app.command()
def preflight(
    config: Path | None = typer.Option(
        None, "--config", "-c", help="Also check what this manifest's run needs, including a test call to each model."
    ),
    env_file: Path | None = ENV_FILE_OPTION,
) -> None:
    """Check this host can run a war-game; list every failure with its fix and exit 1 if any.

    Without --config it checks the host tools any run needs: OpenShell and its gateway, Docker when the
    gateway runs sandboxes on it, and garak.
    """
    from agent_hardener.config import load_config
    from agent_hardener.preflight.host import preflight_host_tools
    from agent_hardener.preflight.run import preflight_run
    from agent_hardener.tools.openshell import configure_local_docker_host

    with cli_error_boundary():
        configure_local_docker_host()
        load_cli_env_file(env_file)
        if config is None:
            preflight_host_tools()
        else:
            preflight_run(load_config(str(config)))
        ok("All checks passed.")
