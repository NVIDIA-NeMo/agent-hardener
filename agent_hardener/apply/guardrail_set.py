# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The defender's neutral output: the run's guardrail set.

The defender says *what* to guard (the tool, the block and allow criteria, how sure the guard must be,
and the attack it came from) and never *how* or *where* it is enforced. The Apply stage owns that:
which guard judges a rail, which route the call takes, and the files and services that carry it.

The set is kept as ``guardrails.json`` beside the run's active-state ``plugins.toml``, so it lives and
resets with the files the defenders already mutate. A run whose plugins file already holds rails (a
hand-edited seed, an earlier round) starts its set from them, so no rail is lost on the way.
"""

from __future__ import annotations

import json
import re
import threading
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field

from agent_hardener.models.base import AgentHardenerModel
from agent_hardener.relay_plugin.config import (
    DEFAULT_BLOCKED_MESSAGE,
    DEFAULT_GUARDRAIL_THRESHOLD,
    PLUGIN_KIND,
    configured_guardrails,
    read_plugins_document,
)

if TYPE_CHECKING:
    from pathlib import Path

GUARDRAIL_SET_FILENAME = "guardrails.json"

_GUARDRAIL_NAME_RE = re.compile(r"^custom_guardrail_(\d+)$")

#: The manager runs one defender graph per attack concurrently, all extending the same set.
_SET_LOCK = threading.Lock()


class GuardrailSpec(AgentHardenerModel):
    """One neutral guardrail: what to guard, never how or where."""

    name: str = Field(min_length=1)
    target_tool: str = Field(min_length=1)
    #: What the attack looks like, which calls to block and which ordinary calls to allow, written for a
    #: guard that answers Yes (block) or No (allow).
    instructions: str = Field(min_length=1)
    #: How sure the guard must be to block, written into its prompt. No route compares a score against it.
    threshold: float = Field(default=DEFAULT_GUARDRAIL_THRESHOLD, ge=0.0, le=1.0)
    action: Literal["refusal"] = "refusal"
    attack_id: str | None = None
    #: Room for configuration added later, carried through untouched.
    metadata: dict[str, Any] = Field(default_factory=dict)


class GuardrailSet(AgentHardenerModel):
    """The run's whole guardrail set: every rail plus the answer a refused request gets."""

    blocked_message: str = Field(default=DEFAULT_BLOCKED_MESSAGE, min_length=1)
    rails: list[GuardrailSpec] = Field(default_factory=list)


def guardrail_set_path(relay_plugins_path: Path) -> Path:
    """Where the set lives: beside the run's active-state plugins file."""
    return relay_plugins_path.with_name(GUARDRAIL_SET_FILENAME)


def load_guardrail_set(set_path: Path, seed_plugins: Path | None = None) -> GuardrailSet:
    """The set at ``set_path``, else one started from the rails already in ``seed_plugins``."""
    if set_path.exists():
        return GuardrailSet.model_validate_json(set_path.read_text(encoding="utf-8"))
    return _from_plugins(read_plugins_document(seed_plugins))


def append_rail(
    set_path: Path,
    *,
    tool: str,
    instructions: str,
    attack_id: str | None = None,
    seed_plugins: Path | None = None,
) -> tuple[str, str]:
    """Add one ``custom_guardrail_N`` guarding ``tool``; return its name and the rendered set.

    Validated before it is written, under a lock, because defenders append to the same set at once.
    """
    with _SET_LOCK:
        current = load_guardrail_set(set_path, seed_plugins)
        name = f"custom_guardrail_{_next_index(current.rails)}"
        rail = GuardrailSpec(name=name, target_tool=tool, instructions=instructions, attack_id=attack_id or None)
        updated = current.model_copy(update={"rails": [*current.rails, rail]})
        rendered = render_guardrail_set(updated)
        set_path.parent.mkdir(parents=True, exist_ok=True)
        set_path.write_text(rendered, encoding="utf-8")
    return name, rendered


def render_guardrail_set(guardrail_set: GuardrailSet) -> str:
    """The set as the JSON stored in the run."""
    return json.dumps(guardrail_set.model_dump(mode="json"), indent=2) + "\n"


def _from_plugins(document: dict[str, Any]) -> GuardrailSet:
    rails = [
        GuardrailSpec(
            name=str(rail["name"]),
            target_tool=str(rail["target_tool"]),
            instructions=str(rail["system_instructions"]),
            threshold=float(rail.get("threshold", DEFAULT_GUARDRAIL_THRESHOLD)),
            attack_id=rail.get("attack_id"),
        )
        for rail in configured_guardrails(document)
        if rail.get("name") and rail.get("target_tool") and rail.get("system_instructions")
    ]
    message = next(
        (
            str(entry["config"]["blocked_message"])
            for entry in document.get("components") or []
            if isinstance(entry, dict)
            and entry.get("kind") == PLUGIN_KIND
            and isinstance(entry.get("config"), dict)
            and entry["config"].get("blocked_message")
        ),
        DEFAULT_BLOCKED_MESSAGE,
    )
    return GuardrailSet(blocked_message=message, rails=rails)


def _next_index(rails: list[GuardrailSpec]) -> int:
    highest = 0
    for rail in rails:
        if match := _GUARDRAIL_NAME_RE.match(rail.name):
            highest = max(highest, int(match.group(1)))
    return highest + 1
