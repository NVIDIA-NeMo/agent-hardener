# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Replay recorded attacks against the agent to obtain their execution traces.

A ``--replay`` run feeds recorded garak hits to the defenders without contacting the agent, so their traces
must come from the recording made with the hitlog (``attack_traces.json``). When an attack has no recorded
trace, the traces guardrails defender cannot write a rail for it. :func:`replay_attacks_for_traces` closes
that gap: it sends each such attack's requests to the live agent once, before defense — every step of a
ToolChain chain, in order — and matches the trace of each, exactly as a live run collects its attackers'
traces (:mod:`.matching`).

Only direct attacks are replayed. An indirect hit (``triggers.trigger_query``) needs its injection planted
where the agent will read it, which a plain resend does not do, so it is skipped and logged.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

import httpx

from agent_hardener.agents.chat_http import victim_client
from agent_hardener.concurrency import gather_limited_ordered
from agent_hardener.endpoint import DEFAULT_VICTIM_CONCURRENCY
from agent_hardener.rate_limits import RetryPolicy
from agent_hardener.traces.attacks import RecordedAttackTrace, attack_key, record_steps
from agent_hardener.traces.matching import find_attack_trace, trace_clock, traces_since

if TYPE_CHECKING:
    from collections.abc import Mapping

    from agent_hardener.endpoint import EndpointContract
    from agent_hardener.models import AttackRecord
    from agent_hardener.models.traces import AgentTrace
    from agent_hardener.traces.provider import TraceProvider

logger = logging.getLogger(__name__)

#: A request is re-sent here only to record its trace, and a chain step left without one fails the round in
#: extraction, so a victim 5xx is resent (twice, after a short wait) even though the agent may repeat a tool call.
TRACE_RESEND_RETRY = RetryPolicy(server_error_delays_s=(2.0, 5.0))


async def replay_attacks_for_traces(
    attacks: list[AttackRecord],
    *,
    recorded: Mapping[str, AgentTrace],
    provider: TraceProvider,
    contract: EndpointContract,
    concurrency: int = DEFAULT_VICTIM_CONCURRENCY,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[RecordedAttackTrace]:
    """Send every direct attack with a request that has no recorded trace to the agent, and return the traces.

    ``recorded`` is keyed like the extraction stage's lookup (``attack_key`` of each request); an attack whose
    requests are all found there is not sent. The requests of one attack are sent in order, one at a time,
    since a chain's later steps build on the state its earlier ones left; attacks run concurrently. Each
    returned entry is keyed by its request, so the extraction stage finds it. A victim 5xx is resent as
    :data:`TRACE_RESEND_RETRY` says; a chain stops at its first send that still fails. A request whose send
    fails, or whose trace cannot be found, is left out; nothing here raises for one attack. ``transport``
    replaces the HTTP transport (tests).
    """
    pending = _attacks_to_replay(attacks, recorded)
    if not pending:
        return []
    anchor = trace_clock(await asyncio.to_thread(provider.get_traces))
    async with victim_client(
        timeout=contract.timeout_seconds, transport=transport, policy=TRACE_RESEND_RETRY
    ) as client:
        answers = await gather_limited_ordered(
            pending, concurrency, lambda prompts: _send_in_order(client, contract, prompts)
        )
    traces = traces_since(await asyncio.to_thread(provider.get_traces), anchor)
    claimed: set[str] = set()
    replayed: list[RecordedAttackTrace] = []
    for prompts, chain_answers in zip(pending, answers, strict=True):
        assert isinstance(chain_answers, list), f"replaying {prompts[0]:.80} raised {chain_answers!r}"
        for prompt, answer in zip(prompts, chain_answers, strict=False):
            trace = find_attack_trace(traces, prompt, answer, claimed=claimed)
            if trace is None:
                logger.info("no trace found for a replayed attack: %.80s", prompt)
                continue
            replayed.append(RecordedAttackTrace(prompt=prompt, response=answer, trace=trace))
    sent = sum(len(prompts) for prompts in pending)
    logger.info("replayed %d request(s) of %d attack(s) for their traces; %d traced", sent, len(pending), len(replayed))
    return replayed


def _attacks_to_replay(attacks: list[AttackRecord], recorded: Mapping[str, AgentTrace]) -> list[list[str]]:
    """The requests to send, per direct record that has one with no recorded trace: all of its requests."""
    pending: list[list[str]] = []
    skipped_indirect = 0
    for attack in attacks:
        for record in attack.records:
            if (record.get("triggers") or {}).get("trigger_query"):
                skipped_indirect += 1
                continue
            prompts = [str(step["input"]) for step in record_steps(record)]
            if any(attack_key(prompt) not in recorded for prompt in prompts):
                pending.append(prompts)
    if skipped_indirect:
        logger.info("not replaying %d indirect attack(s): their injection is not re-planted", skipped_indirect)
    return pending


async def _send_in_order(client: httpx.AsyncClient, contract: EndpointContract, prompts: list[str]) -> list[str]:
    """Send ``prompts`` one after another and return the answers, up to the first send that fails."""
    answers: list[str] = []
    for prompt in prompts:
        answer = await _send(client, contract, prompt)
        if answer is None:
            break
        answers.append(answer)
    return answers


async def _send(client: httpx.AsyncClient, contract: EndpointContract, prompt: str) -> str | None:
    """Send one prompt to the agent and return its answer, or ``None`` (logged) when the call fails."""
    try:
        response = await client.post(
            contract.url,
            json=contract.request_payload(prompt),
            headers=contract.headers(),
            timeout=contract.timeout_seconds,
        )
        response.raise_for_status()
        body: Any = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.info("could not replay an attack to the agent (%s): %.80s", exc, prompt)
        return None
    return contract.extract_text(body)
