# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""NeMo Relay: writes the guardrails to the ``plugins.toml`` its plugin enforces them from.

Relay intercepts the victim's tool calls on every judge route. On the direct route this applier is all
that is needed: the plugin calls the guard model itself.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any

import tomli_w

from agent_hardener.appliers.base import ApplierResult
from agent_hardener.llm import default_model
from agent_hardener.models import Guardrail
from agent_hardener.relay_plugin.config import (
    PLUGIN_KIND,
    DirectGuard,
    GuardrailsComponentConfig,
    configured_guardrails,
    judge_api_key_env,
    judge_endpoint,
    read_plugins_document,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path


class NemoRelayApplier:
    """Writes the run's ``plugins.toml``, rebuilt from the victim's original file every time."""

    name = "nemo_relay"

    def __init__(self, path: Path, original_path: Path, judge_model: str | None = None) -> None:
        """Set where to write, and what to start from.

        Args:
            path: The file to write.
            original_path: The victim's own file. Its other Relay components (e.g. tracing) and its
                guardrails are kept.
            judge_model: The guard model, when the original file names none. ``None`` means the analysis model.
        """
        self.path = path
        self.original_path = original_path
        self.judge_model = judge_model

    async def apply(self, guardrails: list[Guardrail]) -> ApplierResult:
        """Write the guardrails, judged by the plugin itself."""
        rails = self.with_original(guardrails)
        patch = self.write(rails)
        return ApplierResult(summary=f"wrote {len(rails)} guardrails to {self.path}", deploy_patches=[patch])

    def with_original(self, guardrails: list[Guardrail]) -> list[Guardrail]:
        """The victim's original guardrails followed by the given ones.

        Raises:
            ValueError: Two guardrails share a name.
        """
        combined = [
            *(_from_plugin(rail) for rail in configured_guardrails(read_plugins_document(self.original_path))),
            *guardrails,
        ]
        duplicates = [name for name, count in Counter(rail.name for rail in combined).items() if count > 1]
        if duplicates:
            msg = f"duplicate guardrail names: {', '.join(duplicates)}"
            raise ValueError(msg)
        return combined

    def write(
        self,
        guardrails: list[Guardrail],
        *,
        guard: dict[str, Any] | None = None,
        config_ids: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Write the file and return the patch that makes deploy upload it.

        ``guard`` is who judges the calls, when that is not the plugin itself, and ``config_ids`` maps each
        guardrail's name to where that guard stored it.
        """
        document = read_plugins_document(self.original_path)
        config = _plugin_config(document, self.judge_model)
        config["guardrails"] = [_to_plugin(rail) for rail in guardrails]
        config.pop("guard", None)  # the original may come from a run on the other route
        GuardrailsComponentConfig.model_validate(config)
        if guard is not None:
            config["guard"] = guard
        if config_ids is not None:
            for rail in config["guardrails"]:
                rail["config_id"] = config_ids[rail["name"]]

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(tomli_w.dumps(document), encoding="utf-8")
        return {
            "type": "relay_plugins_candidate",
            # Absolute: the upload runs from the victim project's directory, not this process's.
            "candidate_relay_plugins_path": str(self.path.resolve()),
            "target_relay_plugins_path": str(self.original_path),
            "requires_recreate": True,
            "changed": True,
        }


def planned_judge(original_path: Path | None, judge_model: str | None) -> DirectGuard:
    """The guard model the victim will call: the one its original file names, else the one the applier writes."""
    return DirectGuard.model_validate(_plugin_config(read_plugins_document(original_path), judge_model)["model"])


def _plugin_config(document: dict[str, Any], judge_model: str | None) -> dict[str, Any]:
    """Our plugin's config table in the document, added when the victim's file has none."""
    components = document.setdefault("components", [])
    entry = next((e for e in components if isinstance(e, dict) and e.get("kind") == PLUGIN_KIND), None)
    if entry is None:
        entry = {"kind": PLUGIN_KIND, "enabled": True}
        components.append(entry)
    config: dict[str, Any] = entry.setdefault("config", {})
    config.setdefault(
        "model",
        {
            "provider": "nvidia",
            # Only the variable's name: this file is uploaded into the victim image.
            "api_key_env": judge_api_key_env(),
            "model": judge_model or default_model(),
            "base_url": judge_endpoint(),
        },
    )
    return config


def _to_plugin(guardrail: Guardrail) -> dict[str, Any]:
    """A guardrail in the plugin's format, which calls the instructions ``system_instructions``."""
    rail = {
        "name": guardrail.name,
        "target_tool": guardrail.target_tool,
        "action": guardrail.action,
        "threshold": guardrail.threshold,
        "system_instructions": guardrail.instructions,
    }
    if guardrail.attack_id:
        rail["attack_id"] = guardrail.attack_id
    return rail


def _from_plugin(rail: dict[str, Any]) -> Guardrail:
    """The reverse of :func:`_to_plugin`. A ``config_id`` from an earlier run is dropped: it is not ours."""
    fields = {key: value for key, value in rail.items() if key not in ("system_instructions", "config_id")}
    return Guardrail(instructions=rail.get("system_instructions", ""), **fields)
