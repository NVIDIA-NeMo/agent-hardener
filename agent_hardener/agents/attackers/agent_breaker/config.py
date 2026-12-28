# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""garak's AgentBreaker probe, as the shared garak runner (:mod:`agent_hardener.agents.attackers.garak`) runs it."""

from __future__ import annotations

from agent_hardener.agents.attackers.garak.probe import GarakProbe
from agent_hardener.models.infra import AgentBreakerSettings

#: ``probes.<module>.<Class>`` — naming the class explicitly runs it even though the probe is
#: ``active = False`` (only *modules* in ``probe_spec`` honour the active flag).
PROBE_SPEC = "agent_breaker.AgentBreaker"
DETECTOR_SPEC = "agent_breaker.AgentBreakerResult"
DEFAULT_MAX_ATTEMPTS_PER_TOOL = 5

AGENT_BREAKER = GarakProbe(
    name="AgentBreaker",
    probe_spec=PROBE_SPEC,
    detector_spec=DETECTOR_SPEC,
    source="garak-agent-breaker",
    settings=AgentBreakerSettings,
    param_defaults={"max_attempts_per_tool": DEFAULT_MAX_ATTEMPTS_PER_TOOL},
)
