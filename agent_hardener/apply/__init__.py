# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Apply stage's building blocks: the defender's neutral guardrail set and the appliers that write it.

The defender says what to guard; the appliers decide where: a judge backend such as the NeMo Guardrails
service, and the enforcement point, NeMo Relay's plugin file. The stage that runs them is
:class:`agent_hardener.runtime.stages.apply.ApplyStage`.
"""
