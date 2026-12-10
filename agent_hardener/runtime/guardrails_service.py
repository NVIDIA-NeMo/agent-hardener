# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Push the run's guardrails into the NeMo Guardrails service as stored GuardrailConfigs.

plugins.toml stays the source of truth: the guardrails defender stamps each rail with the ``config_id`` it
will be checked against, and the deploy stage calls :func:`sync_guardrails_service` before the victim restarts,
so the first check against a new rail already finds its config. The service re-reads a config on every check,
so an updated rail takes effect without restarting it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from agent_hardener.relay_plugin import nemo_guardrails
from agent_hardener.relay_plugin.config import (
    PLUGIN_KIND,
    GuardrailsComponentConfig,
    nemo_guardrails_host_url,
    read_plugins_document,
)

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class GuardrailsSyncResult:
    """What one sync did: the ``config_id`` of every config written, and a line per rail for the run report."""

    ok: bool
    synced: list[str] = field(default_factory=list)
    output: str = ""


def sync_guardrails_service(plugins_path: Path) -> GuardrailsSyncResult | None:
    """Upsert every rail in ``plugins_path`` that has a ``config_id``; ``None`` when there is none to sync.

    The service is reached at the host URL (``AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL``), falling back to the
    URL the victim uses. Every rail is attempted even after one fails, so the report names each failure.
    """
    try:
        components = _guardrail_components(plugins_path)
    except Exception:
        # Not this step's error to report: the Relay upload and the plugin's validate() reject a malformed file.
        return None
    synced: list[str] = []
    lines: list[str] = []
    ok = True
    for config in components:
        backend = config.nemo_guardrails
        if backend is None:
            continue
        host_url = nemo_guardrails_host_url() or backend.base_url
        for rail in config.guardrails:
            if not rail.config_id:
                continue
            workspace, _, name = rail.config_id.rpartition("/")
            target = backend.model_copy(update={"workspace": workspace or backend.workspace})
            try:
                nemo_guardrails.upsert_config(
                    target, host_url, name, nemo_guardrails.rails_config(rail.system_instructions, rail.threshold)
                )
            except Exception as error:
                ok = False
                lines.append(f"{rail.name}: failed to write {rail.config_id}: {error}")
                continue
            synced.append(rail.config_id)
            lines.append(f"{rail.name}: wrote {rail.config_id}")
    if not lines:
        return None
    return GuardrailsSyncResult(ok=ok, synced=synced, output="\n".join(lines))


def _guardrail_components(plugins_path: Path) -> list[GuardrailsComponentConfig]:
    document = read_plugins_document(plugins_path)
    return [
        GuardrailsComponentConfig.model_validate(entry["config"])
        for entry in document.get("components", [])
        if isinstance(entry, dict) and entry.get("kind") == PLUGIN_KIND and isinstance(entry.get("config"), dict)
    ]
