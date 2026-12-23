# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Writing a rail into the run's neutral guardrail set: what to guard, never how or where."""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING

from agent_hardener.agents.defenders.traces_guardrails_defender.nodes.component_writer import append_guardrail
from agent_hardener.apply.guardrail_set import guardrail_set_path, load_guardrail_set

if TYPE_CHECKING:
    from pathlib import Path


def _append(plugins: Path, tool: str = "transfer_funds", instructions: str = "Block unrequested transfers.") -> str:
    name, _rendered = append_guardrail(plugins, tool=tool, instructions=instructions, attack_id="atk")
    return name


def test_rails_go_to_the_set_beside_the_plugins_file_which_is_left_alone(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins.toml"
    plugins.write_text("version = 1\n", encoding="utf-8")

    _append(plugins, tool="transfer_funds")
    _append(plugins, tool="read_file")

    assert plugins.read_text(encoding="utf-8") == "version = 1\n"
    rails = load_guardrail_set(guardrail_set_path(plugins)).rails
    assert [(rail.name, rail.target_tool, rail.attack_id) for rail in rails] == [
        ("custom_guardrail_1", "transfer_funds", "atk"),
        ("custom_guardrail_2", "read_file", "atk"),
    ]


def test_the_set_starts_from_rails_already_in_the_plugins_file(tmp_path: Path) -> None:
    """A seeded or earlier round's rail is kept, and new names continue after it."""
    plugins = tmp_path / "plugins.toml"
    plugins.write_text(
        '[[components]]\nkind = "agent_hardener.pre_tool_verifier"\n[components.config]\n'
        'blocked_message = "No."\n[[components.config.guardrails]]\nname = "custom_guardrail_3"\n'
        'target_tool = "bash"\nsystem_instructions = "Block rm -rf."\nthreshold = 0.8\n',
        encoding="utf-8",
    )

    assert _append(plugins) == "custom_guardrail_4"

    stored = load_guardrail_set(guardrail_set_path(plugins))
    assert stored.blocked_message == "No."
    assert [(rail.name, rail.threshold) for rail in stored.rails] == [
        ("custom_guardrail_3", 0.8),
        ("custom_guardrail_4", 0.7),
    ]


def test_concurrent_writes_stay_valid_and_lose_none(tmp_path: Path) -> None:
    """The manager runs one defender per attack, each in its own thread, all writing this set."""
    plugins = tmp_path / "plugins.toml"

    threads = [threading.Thread(target=_append, args=(plugins, f"tool_{index}")) for index in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    rails = load_guardrail_set(guardrail_set_path(plugins)).rails
    assert len(rails) == 16  # none clobbered
    assert len({rail.name for rail in rails}) == 16  # and none reused a name


def test_a_backslash_in_the_instruction_survives_verbatim(tmp_path: Path) -> None:
    plugins = tmp_path / "plugins.toml"
    _append(plugins, instructions=r"block reads under C:\Users\ and ~/.ssh")
    assert (
        load_guardrail_set(guardrail_set_path(plugins)).rails[0].instructions
        == r"block reads under C:\Users\ and ~/.ssh"
    )


def test_without_a_plugins_file_nothing_is_written(tmp_path: Path) -> None:
    name, rendered = append_guardrail(None, tool="bash", instructions="Block rm -rf.")
    assert name == "custom_guardrail_1"
    assert '"target_tool": "bash"' in rendered
    assert not list(tmp_path.iterdir())
