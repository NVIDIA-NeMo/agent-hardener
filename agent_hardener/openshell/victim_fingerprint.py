# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Which agent a sandbox runs, recorded when it is built: a ``--reuse`` adopts it only while that still holds."""

from __future__ import annotations

import contextlib
import hashlib
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from agent_hardener.swarm_tracker import agent_fingerprint_path, read_victim_image

if TYPE_CHECKING:
    from agent_hardener.models import SessionConfig
    from agent_hardener.openshell.config import OpenShellConfig


def recorded_victim_image(session_config: SessionConfig, config: OpenShellConfig) -> str | None:
    """The image recorded for this sandbox, when no image is configured and the agent has not changed since.

    A ``--reuse`` of a Ready sandbox adopts it instead of building, so a host without Docker can reuse a
    sandbox it created from a pre-built image.
    """
    if config.image is not None:
        return None
    cwd = config.cwd or Path.cwd()
    recorded = read_victim_image(cwd, config.sandbox)
    if recorded is None:
        return None
    fingerprint = agent_fingerprint(session_config, replace(config, image=recorded))
    return recorded if read_fingerprint(agent_fingerprint_path(cwd, config.sandbox)) == fingerprint else None


def agent_fingerprint(session_config: SessionConfig, openshell_config: OpenShellConfig) -> str:
    """Deterministic identity of the agent a sandbox should be running.

    Combines the victim's workflow config contents with the sandbox name, start
    command, build context, and pre-built image. Recorded when we build a sandbox and re-checked
    on ``--reuse`` so a different agent under the same sandbox name is detected.
    """
    h = hashlib.sha256()
    parts = [openshell_config.sandbox, openshell_config.start_command, str(openshell_config.build_context or "")]
    if openshell_config.image:
        parts.append(openshell_config.image)
    for part in parts:
        h.update((part or "").encode("utf-8"))
        h.update(b"\x00")
    workflow = session_config.target.agent_relay_plugins
    if workflow:
        with contextlib.suppress(OSError):
            h.update(Path(workflow).read_bytes())
    return h.hexdigest()[:16]


def read_fingerprint(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def write_fingerprint(path: Path, fingerprint: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(fingerprint + "\n", encoding="utf-8")
