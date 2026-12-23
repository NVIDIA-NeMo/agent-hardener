# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``guardrails`` commands: manage what a run stored outside itself, in the NeMo Guardrails service."""

from __future__ import annotations

from pathlib import Path

import typer

from agent_hardener.cli._app import DEFAULT_MANIFEST, app
from agent_hardener.cli._errors import cli_error_boundary
from agent_hardener.display.console import ok, warn

guardrails_app = typer.Typer(help="Manage the guardrails a run stored in the NeMo Guardrails service.")
app.add_typer(guardrails_app, name="guardrails")


@guardrails_app.command("cleanup")
def cleanup(
    run: str = typer.Option(..., "--run", help="The run id whose NeMo Guardrails configs to delete."),
    config: Path = typer.Option(DEFAULT_MANIFEST, "--config", "-c", help="The manifest the run used."),
) -> None:
    """Delete a finished run's NeMo Guardrails configs, as listed in its service_configs.json.

    Only configs named for that run are deleted; one already gone counts as deleted. What could not be
    deleted stays listed, so the command can be run again.
    """
    from agent_hardener.apply.nemo_guardrails import cleanup_run_configs, inventory_path
    from agent_hardener.config import load_config
    from agent_hardener.enforcement import resolve_enforcement
    from agent_hardener.errors import ApplyFailedError, ConfigError
    from agent_hardener.swarm_tracker.layout import run_logs_dir

    with cli_error_boundary():
        session = load_config(str(config))
        run_dir = run_logs_dir(session.storage.root_dir) / run
        if not inventory_path(run_dir).exists():
            raise ConfigError(
                f"run {run} has no NeMo Guardrails inventory at {inventory_path(run_dir)}",
                remediation="Check the run id and --config; a run that stored no configs has nothing to delete.",
            )
        result = cleanup_run_configs(run_dir, resolve_enforcement(session.enforcement).nemo_guardrails)
        for ref in result.deleted:
            ok(f"Deleted {ref}")
        for ref in result.gone:
            ok(f"{ref} was already gone")
        if result.failed:
            for ref, reason in result.failed.items():
                warn(f"{ref} was not deleted: {reason}")
            raise ApplyFailedError(
                f"{len(result.failed)} NeMo Guardrails config(s) of run {run} were not deleted",
                remediation="Fix the cause above, then run this command again.",
            )
