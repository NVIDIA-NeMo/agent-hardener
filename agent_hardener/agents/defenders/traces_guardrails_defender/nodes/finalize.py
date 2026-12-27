# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Turn the best-graded draft into the guardrail the defender outputs."""

from __future__ import annotations

from itertools import count
from typing import Any

from agent_hardener.models import Guardrail

from ..state import DefenderState  # noqa: TC001 - LangGraph reads node annotations at runtime

#: Where the run may put an iterator of guardrail numbers in the context, for its defenders to share.
GUARDRAIL_NUMBERS_KEY = "guardrail_numbers"


def finalize_node(state: DefenderState) -> dict[str, Any]:
    """Name the chosen draft and make it a guardrail."""
    rail = state.rail
    if rail is None:  # unreachable: routing only sends generated rails here
        msg = "finalize_node needs a rail"
        raise ValueError(msg)
    # Shared by the defenders running at the same time, so no two of them get the same number.
    numbers = state.input.context.get(GUARDRAIL_NUMBERS_KEY) or count(1)
    guardrail = Guardrail(
        name=f"custom_guardrail_{next(numbers)}",
        target_tool=rail.target_tool,
        instructions=rail.system_instructions,
        attack_id=state.attack,
    )
    return {"guardrail": guardrail}
