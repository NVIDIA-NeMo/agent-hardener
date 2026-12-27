# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Appliers: put the defenders' guardrails into effect.

The defenders say *what* to guard; an applier decides *how* it is enforced:

- :class:`NemoRelayApplier`: the Relay plugin in the victim calls the guard model itself.
- :class:`NemoGuardrailsApplier`: the plugin asks the NeMo Guardrails service, which calls the guard model.
"""

from agent_hardener.appliers.base import Applier, ApplierResult
from agent_hardener.appliers.nemo_guardrails_applier import NemoGuardrailsApplier, NemoGuardrailsSettings
from agent_hardener.appliers.nemo_relay_applier import NemoRelayApplier

__all__ = [
    "Applier",
    "ApplierResult",
    "NemoGuardrailsApplier",
    "NemoGuardrailsSettings",
    "NemoRelayApplier",
]
