# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The extraction stage: each attack hit's traces, and the chain built from them, once per round before defense.

Live attackers: the victim's traces since the attack stage started are matched to every request of every hit
and recorded (``round_<N>/attack_traces.json``) for a later replay. A replay loads that recording and sends the
attacks it has no trace for to the agent, once per run. Either way, each hit's
:class:`~agent_hardener.models.traces.ChainTrace` is then built here; defense and validation only read it
(:func:`~agent_hardener.traces.attacks.record_chain`).
"""

from __future__ import annotations

import asyncio
import logging
from time import perf_counter
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.preloaded import load_preloaded_attack_traces
from agent_hardener.agents.victims.openshell_victim import contract_for
from agent_hardener.events import EventType
from agent_hardener.models.traces import ChainTrace
from agent_hardener.traces import trace_clock, traces_since
from agent_hardener.traces.attacks import (
    ATTACK_TRACES_FILENAME,
    attack_key,
    attacker_instance_id,
    by_prompt,
    collect_attack_traces,
    dump_recording,
    is_toolchain_record,
    record_attacked_tool,
    record_chain_id,
    record_prompt,
    record_steps,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterable, Mapping
    from datetime import datetime

    from agent_hardener.models import AttackRecord, SessionConfig
    from agent_hardener.runtime.round_store import RoundStore
    from agent_hardener.runtime.run_recorder import RunRecorder
    from agent_hardener.traces import AgentTrace, TraceProvider
    from agent_hardener.traces.attacks import RecordedAttackTrace


logger = logging.getLogger(__name__)


class ExtractionStage:
    """Collect (or replay for) the attack traces and build every hit's chain."""

    def __init__(
        self,
        config: SessionConfig,
        trace_provider: TraceProvider | None,
        replay_attacks: Callable[..., Awaitable[list[RecordedAttackTrace]]],
        verify_tool_path: Callable[[list[AttackRecord] | None], None],
    ) -> None:
        self.config = config
        self.trace_provider = trace_provider
        self.replay_attacks = replay_attacks
        # Proves tool calls reach Relay; a replay that re-sends attacks is the run's first tool traffic.
        self.verify_tool_path = verify_tool_path
        # A replay sends the attacks with no recorded trace to the agent once, in its first round, and
        # reuses what that produced: later rounds' agent already carries rails written from those traces.
        self._replay_traces: dict[str, AgentTrace] | None = None

    async def anchor(self, recorder: RunRecorder) -> datetime | None:
        """The trace clock before the attack stage, so the round's traces exclude earlier traffic."""
        provider = self._live_provider()
        if provider is None:
            return None
        try:
            return trace_clock(await asyncio.to_thread(provider.get_traces))
        except Exception:
            recorder.logger.warning("could not read traces before the attack stage", exc_info=True)
            return None

    async def run(
        self, recorder: RunRecorder, store: RoundStore, attacks: list[AttackRecord], anchor: datetime | None
    ) -> list[AttackRecord]:
        recorder.emit(EventType.PHASE_STARTED, phase="extraction", count=len(attacks))
        started_at = perf_counter()
        # A replay loads its recording, and replays the attacks the recording has no trace for to obtain theirs.
        recorded = self._recorded_traces(recorder)
        replay_provider = self._replay_provider()
        live_provider = self._live_provider()
        traces = {
            **(
                await self._replay_for_traces(replay_provider, recorder, store, attacks, recorded)
                if replay_provider is not None
                else {}
            ),
            **recorded,
            **(await self._collect(live_provider, recorder, store, attacks, anchor) if live_provider else {}),
        }
        extracted = extract_chains(attacks, traces)
        recorder.emit(
            EventType.PHASE_COMPLETED,
            phase="extraction",
            count=len(extracted),
            traces=len(traces),
            chains=sum(1 for attack in extracted for chain in attack.chains if chain is not None),
            skipped=sum(len(attack.chain_errors) for attack in extracted),
            duration_seconds=round(perf_counter() - started_at, 6),
        )
        return extracted

    def _live_provider(self) -> TraceProvider | None:
        """The trace provider when live attackers ran this round, else ``None``."""
        return self.trace_provider if self.config.attackers else None

    def _replay_provider(self) -> TraceProvider | None:
        """The trace provider in a replay run (recorded hits, no live attacker), else ``None``."""
        replay = not self.config.attackers and bool(self.config.preloaded_attacks)
        return self.trace_provider if replay else None

    def _recorded_traces(self, recorder: RunRecorder) -> dict[str, AgentTrace]:
        """Traces recorded by an earlier run, for a replay (``--replay``; ``--with-traces PATH`` to pick the file).

        The CLI already validated the file, so a failure here (it changed since) is logged and the replayed
        hits are treated as unrecorded: :meth:`_replay_for_traces` then sends them to the agent.
        """
        try:
            return load_preloaded_attack_traces(self.config.preloaded_attacks)
        except Exception:
            recorder.logger.warning("could not load the recorded attack traces; replaying without them", exc_info=True)
            return {}

    async def _replay_for_traces(
        self,
        provider: TraceProvider,
        recorder: RunRecorder,
        store: RoundStore,
        attacks: list[AttackRecord],
        recorded: dict[str, AgentTrace],
    ) -> dict[str, AgentTrace]:
        """Traces for the replayed attacks that have no recorded one, obtained by sending them to the agent.

        Done once per run, in its first round, and written to that round's ``attack_traces.json``; later
        rounds reuse the result. A failure never fails the round: those attacks reach the defenders without
        a trace, and the defender reports it.
        """
        if self._replay_traces is not None:
            return self._replay_traces
        try:
            replayed = await self.replay_attacks(
                attacks,
                recorded=recorded,
                provider=provider,
                contract=contract_for(self.config.target.base_url, self.config.victim),
            )
        except Exception:
            recorder.logger.warning("could not replay the attacks for their traces", exc_info=True)
            replayed = []
        self._replay_traces = by_prompt(replayed)
        if replayed:
            # The replay was the run's first tool traffic: prove it reaches Relay before writing guardrails.
            self.verify_tool_path(None)
            path = store.write_round_json(ATTACK_TRACES_FILENAME, dump_recording(replayed))
            recorder.emit(
                EventType.ARTIFACT_WRITTEN, artifact=ATTACK_TRACES_FILENAME, path=str(path), count=len(replayed)
            )
        return self._replay_traces

    async def _collect(
        self,
        provider: TraceProvider,
        recorder: RunRecorder,
        store: RoundStore,
        attacks: list[AttackRecord],
        anchor: datetime | None,
    ) -> dict[str, AgentTrace]:
        """Match this round's live attack hits to their traces and record them for a later replay.

        Runs whenever the global ``traces`` flag is on and live attackers ran, never depending on component
        flags: the recording is what makes a replay with traces possible. A trace failure does not fail the
        round: a ToolChain hit left without the trace of a step is skipped by extraction.
        """
        try:
            fetched = await asyncio.to_thread(provider.get_traces)
            window = traces_since(fetched, anchor)
            recorded = collect_attack_traces(attacks, window)
        except Exception:
            recorder.logger.warning(
                "could not collect attack traces; single-request hits are defended without one, ToolChain hits "
                "are skipped",
                exc_info=True,
            )
            return {}
        # Each stage of the match is counted, so a run that ends with no traces says where they were lost.
        counts = {
            "hits": sum(1 for attack in attacks for record in attack.records if record_prompt(record)),
            "fetched": len(fetched),
            "in_window": len(window),
        }
        if counts["hits"] and not recorded:
            recorder.logger.warning(
                "0 of %(hits)d attack hits matched a victim trace (%(fetched)d traces fetched, %(in_window)d in "
                "the attack window); trace-based defenders have nothing to work from",
                counts,
            )
        path = store.write_round_json(ATTACK_TRACES_FILENAME, dump_recording(recorded))
        recorder.emit(
            EventType.ARTIFACT_WRITTEN, artifact=ATTACK_TRACES_FILENAME, path=str(path), count=len(recorded), **counts
        )
        return by_prompt(recorded)


def extract_chains(attacks: Iterable[AttackRecord], traces: Mapping[str, AgentTrace]) -> list[AttackRecord]:
    """Build each hit's chain once, after its traces are collected and before defense.

    Each step's trace is looked up by its input (:func:`~agent_hardener.traces.attacks.attack_key`). The last
    step is the hit's prompt, the request garak scored.

    A single-request hit with no trace gets ``None`` and keeps the single-prompt path. A hit whose chain
    cannot be built — a ToolChain step with no trace, an AgentBreaker or ToolChain hit whose notes name no
    tool — gets ``None`` too, and the reason in ``chain_errors``: without every step's trace the chain can be
    neither defended nor replayed, but the round's other hits still can.
    """
    return [_extract(attack, traces) for attack in attacks]


def _extract(attack: AttackRecord, traces: Mapping[str, AgentTrace]) -> AttackRecord:
    attacker_instance_id(attack)  # raises for an attack the attack stage did not stamp: not one hit's fault
    chains: list[ChainTrace | None] = []
    errors: dict[int, str] = {}
    for record_index, record in enumerate(attack.records):
        try:
            chains.append(_record_chain(attack, record_index, record, traces))
        except ValueError as exc:
            logger.warning("skipping attack hit %s: %s", record_chain_id(attack, record_index), exc)
            chains.append(None)
            errors[record_index] = str(exc)
    return attack.model_copy(update={"chains": chains, "chain_errors": errors})


def _record_chain(
    attack: AttackRecord, record_index: int, record: dict[str, Any], traces: Mapping[str, AgentTrace]
) -> ChainTrace | None:
    record_attacked_tool(record)  # raises for an AgentBreaker or ToolChain hit whose notes name no tool
    steps = record_steps(record)
    found = [traces.get(attack_key(str(step["input"]))) for step in steps]
    chain_id = record_chain_id(attack, record_index)
    if not is_toolchain_record(record) and (not found or found[0] is None):
        return None
    missing = [index for index, trace in enumerate(found, start=1) if trace is None]
    if missing:
        msg = f"{attack.agent_name} hit {chain_id}: no trace for chain step(s) {missing} of {len(steps)}"
        raise ValueError(msg)
    if attack_key(record_prompt(record)) != attack_key(str(steps[-1]["input"])):
        msg = f"{attack.agent_name} hit {chain_id}: its prompt is not its last chain step"
        raise ValueError(msg)
    return ChainTrace(
        chain_id=chain_id,
        attacker_instance_id=attacker_instance_id(attack),
        attacker_name=attack.agent_name,
        steps=[trace for trace in found if trace is not None],
    )
