# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The customer skills shipped with the package, and the copies ``agent-hardener skills install`` writes.

The skills live inside the package so the copy a user gets always matches the version they installed.
"""

from __future__ import annotations

import shutil
from pathlib import Path

#: Running and reading war-games.
SKILL_NAME = "agent-hardener"
#: Getting a machine ready for one: Docker, OpenShell, NeMo Helix, model keys, ports.
SETUP_SKILL_NAME = "agent-hardener-setup"
SKILL_NAMES = (SKILL_NAME, SETUP_SKILL_NAME)

#: Where each kind of coding agent looks for project skills, relative to the project root.
TARGETS = {"claude": Path(".claude/skills"), "agents": Path(".agents/skills")}

# Kept out of the installed copy: ``tests.json`` (routing cases) and ``evals/`` (skill test cases) are for
# this repo only.
_NOT_INSTALLED = shutil.ignore_patterns("tests.json", "evals", "__pycache__")


def bundled_skill_dir(name: str = SKILL_NAME) -> Path:
    """Return the directory of a skill bundled with this package."""
    if name not in SKILL_NAMES:
        raise ValueError(f"no bundled skill named {name!r}; bundled: {', '.join(SKILL_NAMES)}")
    return Path(__file__).parent / name


def install_skill(
    root: Path, *, target: str = "claude", force: bool = False, name: str = SKILL_NAME
) -> tuple[Path, bool]:
    """Copy one bundled skill into ``<root>/<target skills dir>/``.

    An existing copy is kept unless ``force`` is set, so a user's edits are never silently clobbered.

    Args:
        root: The user's project directory.
        target: A key of :data:`TARGETS`: ``claude`` (Claude Code) or ``agents`` (Codex, Cursor).
        force: Replace an existing copy.
        name: Which bundled skill (a member of :data:`SKILL_NAMES`).

    Returns:
        The installed skill directory, and whether it was written on this call.
    """
    source = bundled_skill_dir(name)
    dest = root / TARGETS[target] / name
    if dest.exists():
        if not force:
            return dest, False
        shutil.rmtree(dest)
    shutil.copytree(source, dest, ignore=_NOT_INSTALLED)
    return dest, True


def install_skills(root: Path, *, target: str = "claude", force: bool = False) -> list[tuple[Path, bool]]:
    """Copy every bundled skill into ``<root>/<target skills dir>/``; see :func:`install_skill`."""
    return [install_skill(root, target=target, force=force, name=name) for name in SKILL_NAMES]
