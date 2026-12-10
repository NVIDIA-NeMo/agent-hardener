# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A garak probe's default parameters, read from the garak venv without running a scan.

One run of ``_garak_probe_worker.py`` under the garak-venv interpreter. A failure raises; nothing falls back.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from agent_hardener.agents.attackers.garak_probes import GarakProbe, split_plugin
from agent_hardener.garak_venv import garak_subprocess_env, require_garak_python

_WORKER = Path(__file__).resolve().parent / "_garak_probe_worker.py"
#: garak's import alone takes seconds; this bounds a hung interpreter.
_TIMEOUT_SECONDS = 300


async def probe_defaults(probe: GarakProbe, log_dir: Path) -> dict[str, Any]:
    """Every parameter garak's ``probe`` reads, with its default (its ``DEFAULT_PARAMS``).

    The worker's stderr goes to ``<log_dir>/<probe source>.params.log``.
    """
    log_path = log_dir / f"{probe.source}.params.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as log_file:
        process = await asyncio.create_subprocess_exec(
            require_garak_python(),
            str(_WORKER),
            *split_plugin(probe.probe),
            stdout=asyncio.subprocess.PIPE,
            stderr=log_file,
            env=garak_subprocess_env(),
        )
        try:
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=_TIMEOUT_SECONDS)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise
    if process.returncode != 0:
        raise RuntimeError(
            f"reading {probe.probe}'s DEFAULT_PARAMS from garak exited {process.returncode}; see {log_path}"
        )
    defaults = json.loads(stdout)
    assert isinstance(defaults, dict), f"garak gave {type(defaults).__name__} for {probe.probe}'s DEFAULT_PARAMS"
    assert defaults, f"garak gave no DEFAULT_PARAMS for {probe.probe}"
    return defaults
