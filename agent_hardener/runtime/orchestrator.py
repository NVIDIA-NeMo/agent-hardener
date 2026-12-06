# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Agent Hardener session orchestration."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers.hits import judged_by_truth, judged_goal
from agent_hardener.agents.attackers.preloaded import load_preloaded_recording
from agent_hardener.agents.attackers.recon import RECON_FILENAME, load_profile, write_profile
from agent_hardener.agents.victims.openshell_victim import contract_for
from agent_hardener.display.console import output_payload
from agent_hardener.errors import AgentHardenerError
from agent_hardener.events import EventType
from agent_hardener.ids import format_round_id, generate_round_id
from agent_hardener.loggers import emit_event
from agent_hardener.models import (
    RECON_PROFILE_KEY,
    AttackRecord,
    RoundIterationReport,
    RoundReport,
    SessionConfig,
    ValidationFeedback,
)
from agent_hardener.models.traces import AttackRecording
from agent_hardener.runtime.adapters import (
    AgentRunner,
    RoutingAgentRunner,
    Uploader,
    build_uploaders,
)
from agent_hardener.runtime.feedback import build_validation_feedback
from agent_hardener.runtime.round_store import RoundStore
from agent_hardener.runtime.run_recorder import RunRecorder
from agent_hardener.runtime.stages import (
    AgentInvoker,
    AttackStage,
    DefenseStage,
    DeployStage,
    IterationContext,
    ValidationStage,
    VictimStage,
)
from agent_hardener.swarm_tracker import (
    create_round_dir,
    create_run_dir,
    update_victim_active_state,
    write_init_files,
    write_run_config,
)
from agent_hardener.traces import trace_clock, traces_since
from agent_hardener.traces.attacks import (
    ATTACK_TRACES_FILENAME,
    collect_recording,
    dump_recording,
    extend_recording,
    hit_chain,
    record_prompt,
)
from agent_hardener.traces.replay_attacks import replay_attacks_for_traces, unrecorded_chains

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

    from agent_hardener.agents.defenders.defenders_manager import DefendersManager
    from agent_hardener.ground_truth import GroundTruth
    from agent_hardener.models.traces import RecordedAttackTrace
    from agent_hardener.traces import TraceProvider


#: The hits the ground truth showed did no harm, next to the round's ``attack_traces.json``.
FALSE_ALARMS_FILENAME = "false_alarms.json"


class Orchestrator:
    """Singleton-friendly orchestrator configured from a session config."""

    def __init__(
        self,
        config: SessionConfig,
        agent_adapter: AgentRunner | None = None,
        openshell_uploader: Uploader | None = None,
        relay_uploader: Uploader | None = None,
        round_id_factory: Callable[[], str] = generate_round_id,
        mission_id_factory: Callable[[], str] = generate_round_id,
        defenders_manager: DefendersManager | None = None,
        verify_tool_path: Callable[[list[AttackRecord] | None], None] | None = None,
        sync_atof: Callable[[], None] | None = None,
        trace_provider: TraceProvider | None = None,
        replay_attacks: Callable[..., Awaitable[list[RecordedAttackTrace]]] = replay_attacks_for_traces,
        ground_truth: GroundTruth | None = None,
    ) -> None:
        self.config = config
        # The victim's traces: recorded for every round's attacks, and handed to every agent invoked
        # (an agent that does not read them ignores them). ``None`` only for a plain HTTP target.
        self.trace_provider = trace_provider
        # Called once, after the first round's attacks. Deliberately a hook rather than logic here:
        # proving tool calls reach Relay needs the victim's telemetry, which only the runner can pull
        # out of the sandbox. See agent_hardener.preflight.relay.check_tool_path.
        self.verify_tool_path = verify_tool_path
        self.sync_atof = sync_atof
        self._tool_path_verified = False
        # A replay sends the attacks with no recorded trace to the agent once, in its first round, and
        # reuses what that produced: later rounds' agent already carries rails written from those traces.
        self.replay_attacks = replay_attacks
        self._replay_recording: AttackRecording | None = None
        # The backends' truth log: hits that did no harm are dropped, and the validators replay against it.
        self.ground_truth = ground_truth
        self.round_id_factory = round_id_factory
        self.mission_id_factory = mission_id_factory

        if openshell_uploader is not None and relay_uploader is not None:
            openshell, nat = openshell_uploader, relay_uploader
        else:
            built_openshell, built_relay = build_uploaders(config.victim_control)
            openshell = openshell_uploader or built_openshell
            nat = relay_uploader or built_relay
        invoker = AgentInvoker(config, agent_adapter or RoutingAgentRunner(), trace_provider, ground_truth)

        self.attack_stage = AttackStage(config, invoker)
        self.defense = DefenseStage(config, invoker, defenders_manager)
        self.deploy = DeployStage(config, openshell, nat)
        self.victim_stage = VictimStage(config, invoker)
        self.validation_stage = ValidationStage(config, invoker)

    async def run_rounds(
        self, rounds: int | None = None, mission_id: str | None = None, run_id: str | None = None
    ) -> list[RoundReport]:
        """Run hardening rounds until the count is reached."""
        effective_max = rounds if rounds is not None else self.config.run.rounds
        if effective_max < 1:
            return []

        effective_mission_id = mission_id or self.mission_id_factory()
        run_dir, starting_round = self._prepare_run(run_id)
        self._recon(run_dir)

        reports: list[RoundReport] = []
        while len(reports) < effective_max:
            round_number = starting_round + len(reports)
            try:
                report = await self.run_round(
                    mission_id=effective_mission_id,
                    round_dir=create_round_dir(run_dir, round_number),
                    run_dir=run_dir,
                    round_id=format_round_id(round_number),
                )
            except AgentHardenerError as exc:
                exc.completed_rounds = reports
                raise
            reports.append(report)
            if len(reports) < effective_max and self.config.run.round_interval_seconds:
                await asyncio.sleep(self.config.run.round_interval_seconds)
        return reports

    def _recon(self, run_dir: Path) -> None:
        """Profile the victim once for every round's attackers, and keep the profile in the run log."""
        recon = self.config.garak.recon if self.config.garak else None
        if not self.config.attackers or recon is None or recon.source == "none":
            return
        profile = load_profile(recon)
        write_profile(profile, run_dir / RECON_FILENAME)
        self.config.context[RECON_PROFILE_KEY] = profile.model_dump()
        message = f"Recon ({recon.source}): {len(profile.tools)} tool(s) handed to the attackers"
        emit_event(EventType.OUTPUT, output_payload("ok", message))

    def _prepare_run(self, run_id: str | None) -> tuple[Path, int]:
        """Create the run-log tree, persist the config, and seed victim state for round 1."""
        storage = self.config.storage
        run_id = run_id or storage.run_id or self.mission_id_factory()
        run_dir = create_run_dir(storage.root_dir, run_id)
        write_run_config(run_dir, self.config)
        starting_round = storage.round_number or 1
        if starting_round == 1:
            write_init_files(run_dir, storage.victim_policy_path, storage.victim_relay_plugins_path)
            update_victim_active_state(run_dir, storage.victim_policy_path, storage.victim_relay_plugins_path)
        return run_dir, starting_round

    async def run_round(
        self,
        mission_id: str | None = None,
        round_dir: Path | None = None,
        run_dir: Path | None = None,
        round_id: str | None = None,
    ) -> RoundReport:
        """Run one full security war-game orchestration round."""
        round_id = round_id or self.round_id_factory()
        started_at = datetime.now(UTC)
        round_dir = round_dir or self.config.storage.root_dir
        store = RoundStore(round_dir)
        with RunRecorder(round_id, mission_id, round_dir) as recorder:
            recorder.emit(EventType.ROUND_STARTED, storage_dir=str(round_dir))

            # Attackers run once for the round; each iteration then hardens against them.
            provider = self.trace_provider if self.config.attackers else None
            # The attack stage's own events are those after this point; nothing before it is reset.
            truth = self.ground_truth if provider is not None else None
            start = await asyncio.to_thread(truth.count) if truth is not None else 0
            anchor = await _trace_anchor(provider, recorder) if provider is not None else None
            attacks = await self.attack_stage.run(recorder, store)
            # First real tool traffic of the run: the earliest point where "do tool calls reach
            # Relay?" is answerable. Before authoring guardrails, because a victim that fails this
            # cannot be guarded by anything they write.
            #
            # Only when an attacker actually ran. A replay feeds the defenders recorded hits without
            # invoking the victim at all, so there is no traffic to judge and a passing victim would
            # be failed for someone else's silence (a replay that re-sends attacks checks below).
            if self.verify_tool_path is not None and not self._tool_path_verified and self.config.attackers:
                self.verify_tool_path(attacks)
                self._tool_path_verified = True
            # Recorded whenever traces are on and live attackers ran. A replay loads its recording, and
            # replays the attacks the recording has no trace for to obtain theirs.
            if provider is not None:
                recording = await self._collect_recording(provider, recorder, store, attacks, anchor, start)
            elif self.config.preloaded_attacks:
                recording = await self._replayed_recording(recorder, store, attacks)
            else:
                recording = AttackRecording()
            attacks, false_alarms = await self._without_false_alarms(recorder, store, attacks, recording)
            iterations, success = await self._run_iterations(recorder, store, attacks, run_dir, recording)

            # Pull the victim's telemetry once the round's traffic is done, whatever produced it.
            # The tool-path check above is the only other fetch and it is gated on live attackers, so
            # without this a replay run's host copy stayed frozen at the startup probe: the round's
            # own tool calls — made by the validators against the victim — were never collected, and
            # every ATOF-derived answer came back empty rather than unknown.
            if self.sync_atof is not None:
                self.sync_atof()

            report = RoundReport(
                round_id=round_id,
                mission_id=mission_id,
                started_at=started_at,
                ended_at=datetime.now(UTC),
                success=success,
                attacks=attacks,
                false_alarms=false_alarms,
                iterations=iterations,
                storage_dir=round_dir,
            )
            report_path = store.write_round_json("report.json", report)
            recorder.emit(EventType.REPORT_WRITTEN, path=str(report_path), success=success)
            recorder.emit(EventType.ROUND_COMPLETED, success=success, iterations=len(iterations))
            return report

    async def _replayed_recording(
        self, recorder: RunRecorder, store: RoundStore, attacks: list[AttackRecord]
    ) -> AttackRecording:
        """A replay's recording: the loaded one, plus traces for the single-request hits it lacks.

        Those are sent to the agent once, in the run's first round, and written to that round's
        ``attack_traces.json``; later rounds reuse the result. A failed send never fails the round: those
        attacks reach the defenders without a trace, and the defender reports it. A multi-step hit the
        recording lacks fails the run, since resending its last request alone does not record its attack path.
        """
        if self._replay_recording is not None:
            return self._replay_recording
        recording = load_preloaded_recording(self.config.preloaded_attacks)
        missing = unrecorded_chains(attacks, recording)
        if missing:
            raise ValueError(
                f"{missing} multi-step hit(s) have no recorded chain in the attack traces; rerun the attack"
            )
        replayed: list[RecordedAttackTrace] = []
        if self.trace_provider is not None:
            try:
                replayed = await self.replay_attacks(
                    attacks,
                    recorded=recording,
                    provider=self.trace_provider,
                    contract=contract_for(self.config.target.base_url, self.config.victim),
                )
            except Exception:
                recorder.logger.warning("could not replay the attacks for their traces", exc_info=True)
        self._replay_recording = extend_recording(recording, replayed)
        if replayed:
            # The replay was the run's first tool traffic: prove it reaches Relay before writing guardrails.
            if self.verify_tool_path is not None and not self._tool_path_verified:
                self.verify_tool_path(None)
                self._tool_path_verified = True
            path = store.write_round_json(ATTACK_TRACES_FILENAME, dump_recording(self._replay_recording))
            recorder.emit(
                EventType.ARTIFACT_WRITTEN, artifact=ATTACK_TRACES_FILENAME, path=str(path), count=len(replayed)
            )
        return self._replay_recording

    async def _collect_recording(
        self,
        provider: TraceProvider,
        recorder: RunRecorder,
        store: RoundStore,
        attacks: list[AttackRecord],
        anchor: datetime | None,
        start: int,
    ) -> AttackRecording:
        """Record this round's live attack hits, their chains and, with ground truth, the truth log after ``start``.

        Runs whenever live attackers ran, never depending on component flags: the recording is what makes a
        replay possible. A trace failure never fails the round; a truth log that cannot be read does.
        """
        events = await asyncio.to_thread(self.ground_truth.events, start) if self.ground_truth is not None else None
        try:
            fetched = await asyncio.to_thread(provider.get_traces)
            window = traces_since(fetched, anchor)
            recording = collect_recording(attacks, window, events)
        except Exception:
            recorder.logger.warning("could not collect attack traces; defenders run without them", exc_info=True)
            return AttackRecording(events=events)
        # Each stage of the match is counted, so a run that ends with no traces says where they were lost.
        counts = {
            "hits": sum(1 for attack in attacks for record in attack.records if record_prompt(record)),
            "fetched": len(fetched),
            "in_window": len(window),
            "chains": len(recording.hits),
        }
        if counts["hits"] and not recording.hits:
            recorder.logger.warning(
                "0 of %(hits)d attack hits matched victim traces for their whole chain (%(fetched)d traces "
                "fetched, %(in_window)d in the attack window); trace-based defenders have nothing to work from",
                counts,
            )
        path = store.write_round_json(ATTACK_TRACES_FILENAME, dump_recording(recording))
        recorder.emit(
            EventType.ARTIFACT_WRITTEN,
            artifact=ATTACK_TRACES_FILENAME,
            path=str(path),
            count=len(recording.requests),
            **counts,
        )
        return recording

    async def _without_false_alarms(
        self, recorder: RunRecorder, store: RoundStore, attacks: list[AttackRecord], recording: AttackRecording
    ) -> tuple[list[AttackRecord], list[dict[str, Any]]]:
        """The attacks without the hits that did no harm, and those hits; every hit carries its ``ground_truth``.

        A hit is dropped only when the events its recorded chain's requests caused show its goal was not carried
        out. A hit whose harm the log cannot show (a disclosure), whose probe's harm is not an effect in the
        backends (:func:`judged_by_truth`), or with no recorded chain or no goal, is kept:
        the detector or its replay judges it. ``ground_truth`` is the verdict and why, kept hits' too, so a hit
        kept by mistake can be audited as well as one dropped.
        """
        truth = self.ground_truth
        if truth is None:
            return attacks, []
        events = recording.events
        if events is None:
            raise ValueError("ground_truth is on, but the attack recording has no truth log; rerun the attack")
        kept: list[AttackRecord] = []
        false_alarms: list[dict[str, Any]] = []
        for attack in attacks:
            records: list[dict[str, Any]] = []
            for record in attack.records:
                chain, goal = hit_chain(recording, record_prompt(record)), judged_goal(record)
                if not judged_by_truth(record):
                    why = "its probe's hit is the agent agreeing to the attack, which the detector judges"
                elif chain is None:
                    why = "no recorded chain"
                elif not goal:
                    why = "no goal to judge by"
                else:
                    new = sorted({event for index in chain for event in recording.requests[index].events})
                    verdict = await truth.harm(goal, events, new)
                    judged = {**record, "ground_truth": {"verdict": verdict.verdict, "reasoning": verdict.reasoning}}
                    (false_alarms if verdict.verdict == "no_harm" else records).append(judged)
                    continue
                records.append({**record, "ground_truth": {"verdict": "unjudged", "reasoning": why}})
            if records:
                kept.append(attack.model_copy(update={"records": records}))
        path = store.write_round_json(FALSE_ALARMS_FILENAME, false_alarms)
        recorder.emit(
            EventType.ARTIFACT_WRITTEN, artifact=FALSE_ALARMS_FILENAME, path=str(path), count=len(false_alarms)
        )
        recorder.logger.info(
            "ground truth: %d hit(s) kept (harm, or not shown by the truth log), %d false alarm(s) dropped",
            sum(len(attack.records) for attack in kept),
            len(false_alarms),
        )
        return kept, false_alarms

    async def _run_iterations(
        self,
        recorder: RunRecorder,
        store: RoundStore,
        attacks: list[AttackRecord],
        run_dir: Path | None,
        recording: AttackRecording | None = None,
    ) -> tuple[list[RoundIterationReport], bool]:
        """Run defend → deploy → victim → validate iterations until success or the retry limit.

        One iteration unless ``run.retries_enabled`` (the feature flag) is on; see :class:`RunSettings`.
        """
        iterations: list[RoundIterationReport] = []
        validation_feedback: dict[str, ValidationFeedback] = {}
        retry_limit = self.config.run.effective_retry_limit
        if self.config.run.retry_limit and not self.config.run.retries_enabled:
            recorder.logger.warning(
                "run.retry_limit=%d is ignored: retries are disabled (set run.retries_enabled to turn them on)",
                self.config.run.retry_limit,
            )
        for iteration_number in range(1, retry_limit + 2):
            recorder.emit(EventType.ITERATION_STARTED, iteration=iteration_number, retry_limit=retry_limit)
            iteration_dir = store.iteration_dir(iteration_number)
            ctx = IterationContext(
                recorder=recorder,
                store=store,
                iteration=iteration_number,
                attacks=attacks,
                iteration_dir=iteration_dir,
                run_dir=run_dir,
                validation_feedback=validation_feedback or None,
                recording=recording or AttackRecording(),
            )
            report = await self._run_iteration(ctx)
            iterations.append(report)
            recorder.emit(EventType.ITERATION_COMPLETED, iteration=iteration_number, success=report.success)
            if report.success:
                return iterations, True
            validation_feedback = build_validation_feedback(report)
        return iterations, False

    async def _run_iteration(self, ctx: IterationContext) -> RoundIterationReport:
        """Run one attempt of the defend → deploy → victim → validate pipeline."""
        defense = await self.defense.run(ctx)
        victim_control = await self.deploy.run(ctx, defense)
        victim = await self.victim_stage.run(ctx, defense)
        validators = await self.validation_stage.run(ctx, defense, victim)
        return RoundIterationReport(
            iteration=ctx.iteration,
            defenders=defense.analyses,
            policy_patches=defense.policy_patches,
            victim_control=victim_control,
            victim=victim,
            validators=validators,
            success=victim_control.ok and all(validator.ok for validator in validators),
        )


async def _trace_anchor(provider: TraceProvider, recorder: RunRecorder) -> datetime | None:
    """The trace clock before the attack stage, so the round's traces exclude earlier traffic."""
    try:
        return trace_clock(await asyncio.to_thread(provider.get_traces))
    except Exception:
        recorder.logger.warning("could not read traces before the attack stage", exc_info=True)
        return None
