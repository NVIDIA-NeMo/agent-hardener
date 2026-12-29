# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``apply`` command: store a run's guardrails in the NeMo Guardrails service the deployed agent will use."""

from __future__ import annotations

import asyncio
import re
import tomllib
from pathlib import Path

import typer

from agent_hardener.cli._app import ENV_FILE_OPTION, app, load_cli_env_file
from agent_hardener.cli._errors import cli_error_boundary
from agent_hardener.display.console import hint, ok

#: The service's own rule for names, short enough that ``-custom-guardrail-<n>`` still fits after it.
_NAME = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
_MAX_NAME_LENGTH = 40


def _valid_name(value: str) -> str:
    if not _NAME.fullmatch(value) or len(value) > _MAX_NAME_LENGTH:
        raise typer.BadParameter(
            f"use lowercase letters, digits and single dashes, starting with a letter, up to {_MAX_NAME_LENGTH} "
            "characters, e.g. my-agent"
        )
    return value


@app.command()
def apply(
    plugins: Path = typer.Argument(..., help="The hardened plugins.toml, e.g. <run>/hardened-image/plugins.toml."),
    url: str = typer.Option(..., "--url", help="The NeMo Guardrails service, as the deployed agent reaches it."),
    model: str = typer.Option(..., "--model", help="The guard model, as the service names it."),
    name: str = typer.Option(
        ...,
        "--name",
        callback=_valid_name,
        help="What the stored guardrails' names start with, e.g. the agent's name. Applying again under the same "
        "name updates them at once, also for an agent already deployed with it.",
    ),
    host_url: str | None = typer.Option(
        None, "--host-url", help="The service as this machine reaches it, when that differs from --url."
    ),
    workspace: str = typer.Option("default", "--workspace", help="The service's workspace to store them in."),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the result here instead of updating the given file."
    ),
    env_file: Path | None = ENV_FILE_OPTION,
) -> None:
    """Store a run's guardrails in the NeMo Guardrails service, and point plugins.toml at them.

    A run's own copies in the service are deleted when the run ends, so do this before deploying the hardened
    agent with a service. The token is read from AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN and never written to the
    file. The service first has to judge a harmless test call.
    """
    from agent_hardener.appliers import NemoGuardrailsApplier, NemoRelayApplier
    from agent_hardener.errors import ConfigError, GuardrailApplyError
    from agent_hardener.models import NemoGuardrailsSettings
    from agent_hardener.preflight.guardrails_service import require_working_service
    from agent_hardener.relay_plugin.config import configured_guardrails, read_plugins_document

    with cli_error_boundary():
        load_cli_env_file(env_file)
        if not plugins.is_file():
            raise ConfigError(f"{plugins} does not exist.", remediation="Pass a run's hardened-image/plugins.toml.")
        try:
            rails = configured_guardrails(read_plugins_document(plugins))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise ConfigError(f"{plugins} is not valid TOML: {exc}", remediation="Fix the file, then retry.") from exc
        if not rails:
            raise ConfigError(f"{plugins} has no guardrails to apply.", remediation="Pass a hardened plugins.toml.")

        service = NemoGuardrailsSettings(url=url, host_url=host_url, workspace=workspace, model=model)
        require_working_service(service)
        destination = output or plugins
        applier = NemoGuardrailsApplier(service, NemoRelayApplier(destination, plugins), owner=name)
        try:
            asyncio.run(applier.apply([]))
        except Exception as exc:
            raise GuardrailApplyError(
                f"The guardrails were not applied, and {destination} was not changed: {exc or type(exc).__name__}",
                remediation="Fix the cause, then run the same command again: it updates what is already stored.",
            ) from exc
        ok(f"Stored {len(rails)} guardrail(s) in workspace {workspace} and updated {destination}", markup=False)
        hint(f"Build the image with it, and set {service.token_env} in the container.", markup=False)
