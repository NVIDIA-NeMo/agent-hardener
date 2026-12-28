# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Transport-level pieces shared by every victim caller.

Request shaping and text extraction moved to :class:`~agent_hardener.endpoint.EndpointContract`, which the
attacker, the victim probe and validator replay all resolve from one config. This module is what sits in
front of it: the HTTP client those callers use (:func:`victim_client`) and the "did the victim even return
JSON?" step.
"""

from __future__ import annotations

from typing import Any

import httpx

from agent_hardener.rate_limits import AsyncRetryTransport, RetryPolicy

#: A victim's rate limit (often its model's 429, passed through) is waited out: the victim never ran the turn.
#: A victim 5xx is not resent, since the agent may already have called its tools; callers count it instead,
#: and only a run of them ends the run.
VICTIM_RETRY = RetryPolicy()


def victim_client(
    *, timeout: float, transport: httpx.AsyncBaseTransport | None = None, policy: RetryPolicy = VICTIM_RETRY
) -> httpx.AsyncClient:
    """The HTTP client for every call to the victim agent.

    ``transport`` replaces the network one (tests); ``policy`` replaces :data:`VICTIM_RETRY` for a caller
    that accepts a repeated tool call.
    """
    return httpx.AsyncClient(transport=AsyncRetryTransport(transport, policy=policy), timeout=timeout)


def response_body_or_text(response: httpx.Response) -> Any:
    """Return the parsed JSON body, or the raw text when the response isn't JSON."""
    try:
        return response.json()
    except ValueError:
        return response.text
