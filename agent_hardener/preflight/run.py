# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The single pre-run gate ``agent-hardener run`` calls before it builds the sandbox."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agent_hardener.errors import run_all_checks
from agent_hardener.preflight.guard import preflight_guard
from agent_hardener.preflight.host import preflight_host
from agent_hardener.preflight.models import preflight_run_models

if TYPE_CHECKING:
    from agent_hardener.models import SessionConfig


def preflight_run(session: SessionConfig, *, reuse: bool = False) -> None:
    """Fail on every unusable host tool, model that won't answer and guard that gives no verdict, in one error."""
    run_all_checks(
        lambda: preflight_host(session, reuse=reuse),
        lambda: preflight_run_models(session),
        lambda: preflight_guard(session),
    )
