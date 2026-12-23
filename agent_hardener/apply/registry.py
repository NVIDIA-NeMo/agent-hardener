# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every applier the Apply stage runs. A new destination for the guardrail set is one more entry here."""

from __future__ import annotations

from agent_hardener.apply.appliers import Applier, RelayPluginsApplier
from agent_hardener.apply.nemo_guardrails import NemoGuardrailsApplier

#: In no particular order: the stage sorts them by :attr:`Applier.order` and skips the disabled ones.
APPLIERS: list[Applier] = [NemoGuardrailsApplier(), RelayPluginsApplier()]
