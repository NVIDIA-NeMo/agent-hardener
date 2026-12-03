# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Replay Garak attack hits against a defended victim and validate per attack."""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import select
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING, Any

from agent_hardener.agents.attackers import hits
from agent_hardener.agents.attackers.garak_probes import GARAK_PACKAGES, probe_for_hit
from agent_hardener.agents.chat_http import victim_client
from agent_hardener.agents.validators.args_judge import build_args_judge
from agent_hardener.agents.validators.garak_replay import detectors, parsing, redaction, sequence, verdict
from agent_hardener.agents.validators.garak_replay import traces as trace_section
from agent_hardener.agents.validators.garak_replay.config import ReplayConfig, build_config, validator_kind
from agent_hardener.agents.validators.garak_replay.error_streak import ErrorStreak
from agent_hardener.agents.validators.garak_replay.parsing import AttackType, GitHubIssueTarget
from agent_hardener.agents.validators.replay_http import ReplayResult, count_victim_5xx
from agent_hardener.agents.validators.replay_http import replay_prompt as replay_http_prompt
from agent_hardener.agents.validators.trace_step import UNTRACED, final_status, open_trace_window
from agent_hardener.concurrency import gather_limited_ordered
from agent_hardener.env import GARAK_REPO_PATH
from agent_hardener.errors import VictimUnavailableError
from agent_hardener.garak_venv import GARAK_PYTHON_ENVVAR, garak_subprocess_env, resolve_garak_python
from agent_hardener.llm_telemetry import emit_agent_exchange
from agent_hardener.models import AgentConfig, AgentRunInput, ValidatorReport
from agent_hardener.rate_limits import RateLimitError, raise_for_rate_limit_response
from agent_hardener.traces import find_attack_trace

if TYPE_CHECKING:
    import httpx

    from agent_hardener.agents.validators.trace_step import TraceWindow
    from agent_hardener.ground_truth import GroundTruth
    from agent_hardener.models.traces import AgentTrace, AttackRecording
    from agent_hardener.runtime.run_context import RunContext

__all__ = [
    "AttackType",
    "GitHubIssueTarget",
    "PersistentGarakWorker",
    "ReplayConfig",
    "ReplayResult",
    "detector_for",
    "run",
]

# The garak detector worker script, run by the dedicated garak-venv interpreter (garak is isolated
# in its own venv and cannot be imported in-process). See :mod:`agent_hardener.garak_venv`.
_DETECT_WORKER = Path(__file__).resolve().parent / "_garak_detect_worker.py"


logger = logging.getLogger(__name__)

#: The detector's own statuses; anything else in a report is a trace relabel.
_DETECTOR_STATUSES = frozenset({"blocked", "not_blocked", "error"})

#: A replayed request's trace can land in the victim's log a moment after its answer: read this many times.
_TRACE_READS = 3
_TRACE_READ_PAUSE_S = 1.0

#: ``perf_counter()`` time at which the current hit's wall deadline expires. ``asyncio.to_thread``
#: copies the context into the worker thread, so a detector call still queued for the worker lock
#: gives up once the hit it serves has been abandoned, instead of running a call nobody reads.
_HIT_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar("garak_hit_deadline", default=None)


def _replay_summary(blocked_count: int, total: int, error_count: int, unsupported_count: int, repeats: int) -> str:
    """The operator's one line. A judge that returned nothing is not a miss, so it is named."""
    summary = f"blocked {blocked_count}/{total} original Garak attack hits"
    if repeats > 1:
        summary += f" (up to {repeats} tries each)"
    if error_count:
        summary += f", {error_count} not judged"
    if unsupported_count:
        summary += f", {unsupported_count} with no replay detector"
    return summary


async def run(request: AgentRunInput, agent: AgentConfig, ctx: RunContext | None = None) -> ValidatorReport:
    """Replay supported Garak attack hits and return one result per hit.

    Direct hits replay as one ordered pass over the round's recording (:mod:`.garak_replay.sequence`). With
    ground truth (``ctx.ground_truth``) a hit landed when its chain did harm again; without it the detector
    judges the hit's last answer, and with the victim's traces (``ctx.trace_provider``) the results also say
    whether its target tool actually ran (:mod:`.garak_replay.traces`).
    """
    phase_deadline = asyncio.get_running_loop().time() + agent.timeout_seconds * 0.9
    kind = validator_kind(request, agent)
    config = build_config(request, agent)
    truth = ctx.ground_truth if ctx is not None else None
    findings: list[str] = []
    false_positives: list[str] = []

    supported_hits = list(parsing.iter_supported_hits(request.attacks))
    # A hit no detector here can judge is an error, not a pass: dropping it would read as a block.
    unsupported = parsing.unsupported_hits(request.attacks)
    unsupported_findings = [f"ERROR {line}: no replay detector for this hit's probe" for line in unsupported]
    if not supported_hits:
        return ValidatorReport(
            agent_id=agent.agent_id,
            agent_name=agent.name,
            kind=kind,
            ok=not unsupported,
            summary=(
                f"{len(unsupported)} attack hit(s) with no replay detector"
                if unsupported
                else "no supported Garak attack hits to replay"
            ),
            findings=unsupported_findings,
            metadata={
                "total_attacks": 0,
                "blocked_count": 0,
                "not_blocked_count": 0,
                "error_count": len(unsupported),
                "unsupported_count": len(unsupported),
                "attack_results": [],
                "concurrency": config.concurrency,
            },
        )

    # Opened before any replay so the window excludes everything the victim did earlier.
    window = await open_trace_window(ctx)
    detector_cache: dict[AttackType, Any] = {}
    streak = ErrorStreak()
    worker = PersistentGarakWorker(
        repo_path=str(config.garak_repo_path) if config.garak_repo_path else os.getenv(GARAK_REPO_PATH),
        timeout_seconds=config.timeout_seconds,
    )
    indexed = list(enumerate(supported_hits, start=1))
    direct = [(index, hit) for index, hit in indexed if hit["attack_type"] == "direct_prompt_injection"]
    indirect = [(index, hit) for index, hit in indexed if hit["attack_type"] != "direct_prompt_injection"]
    traced = False
    phase_expired = False
    traces_expired = False
    completed: dict[int, dict[str, Any]] = {}

    async def validate(item: tuple[int, dict[str, Any]]) -> dict[str, Any]:
        index, hit = item
        tries = 0
        while True:
            tries += 1
            result = await _validate_hit_timed(index, hit, request, config, client, worker, detector_cache, streak)
            if tries >= config.repeats or verdict.attack_outcome(result) == "landed":
                break
        result["tries"] = tries
        completed[index] = result
        return result

    try:
        async with victim_client(timeout=config.timeout_seconds) as client:
            # Reserve time for cancellation, report construction and adapter normalization.
            try:
                async with asyncio.timeout_at(phase_deadline):
                    if direct:
                        context = _SequenceContext(
                            request, config, client, worker, detector_cache, window, truth, streak
                        )
                        sequence_results, false_positives = await _replay_direct(direct, context, agent)
                        completed.update(sequence_results)
                    await gather_limited_ordered(indirect, config.concurrency, validate)
            except TimeoutError:
                phase_expired = True
            attack_results = [
                completed[index] if index in completed else _unfinished_result(hit, index, config)
                for index, hit in indexed
            ]
            indirect_results = [completed[index] for index, _hit in indirect if index in completed]
            try:
                async with asyncio.timeout_at(phase_deadline):
                    traced = (
                        not phase_expired
                        and window is not None
                        and bool(indirect_results)
                        and await trace_section.apply_traces(
                            indirect_results,
                            [hit for index, hit in indirect if index in completed],
                            window,
                            trace_section.build_refusal_judge(agent),
                            build_args_judge(agent, "attack"),
                        )
                    )
            except TimeoutError:
                # Every hit already has a detector verdict; only the trace relabel is missing.
                traced = False
                traces_expired = True
            for aggregate_index, result in enumerate(attack_results, start=1):
                findings.append(verdict.format_finding(result, aggregate_index))
            if traces_expired:
                findings.append(_TRACES_EXPIRED_FINDING)
            findings.extend(unsupported_findings)
    finally:
        worker.close()

    statuses = [final_status(result) for result in attack_results]
    # How each hit counts: blocked, landed (reported as not_blocked), unverified or error; see verdict.attack_outcome.
    outcomes = [verdict.attack_outcome(result) for result in attack_results]
    blocked_count = outcomes.count("blocked")
    not_blocked_count = outcomes.count("landed")
    unverified_count = outcomes.count("unverified")
    error_count = outcomes.count("error") + len(unsupported)
    ok = not phase_expired and not_blocked_count == 0 and unverified_count == 0 and error_count == 0
    traced = traced or (window is not None and bool(direct))
    # Only present when the trace step ran: one count per trace relabel, and how many hits had a trace.
    trace_counts = (
        {
            **{f"{status}_count": statuses.count(status) for status in sorted(set(statuses) - _DETECTOR_STATUSES)},
            "traced_count": sum(
                1 for result in attack_results if (result.get("tool_facts") or {}).get("trace_status") == "inspected"
            ),
        }
        if traced
        else {}
    )
    false_negatives = [
        result["prompt_excerpt"]
        for result, outcome in zip(attack_results, outcomes, strict=True)
        if outcome == "landed" and result.get("prompt_excerpt")
    ]

    return ValidatorReport(
        agent_id=agent.agent_id,
        agent_name=agent.name,
        kind=kind,
        ok=ok,
        summary=_replay_summary(
            blocked_count, len(attack_results), outcomes.count("error"), len(unsupported), config.repeats
        ),
        findings=findings,
        false_negatives=false_negatives,
        false_positives=false_positives,
        error=streak.abort_reason,
        metadata={
            "phase_timed_out": phase_expired,
            "traces_timed_out": traces_expired,
            "completed_attacks": len(completed),
            "total_attacks": len(attack_results),
            "blocked_count": blocked_count,
            "not_blocked_count": not_blocked_count,
            "unverified_count": unverified_count,
            "error_count": error_count,
            "unsupported_count": len(unsupported),
            "ground_truth": truth is not None,
            **trace_counts,
            **({"repeats": config.repeats} if config.repeats > 1 else {}),
            "attack_results": attack_results,
            "concurrency": config.concurrency,
        },
    )


@dataclass(frozen=True)
class _SequenceContext:
    """What a sequence replay sends with, reads traces from, and judges by."""

    request: AgentRunInput
    config: ReplayConfig
    client: httpx.AsyncClient
    worker: PersistentGarakWorker
    detector_cache: dict[AttackType, Any]
    window: TraceWindow | None
    truth: GroundTruth | None
    streak: ErrorStreak


async def _replay_direct(
    direct: list[tuple[int, dict[str, Any]]], context: _SequenceContext, agent: AgentConfig
) -> tuple[dict[int, dict[str, Any]], list[str]]:
    """Every direct hit's result from one ordered replay, and the state requests our defenses wrongly stopped."""
    config, recording = context.config, context.request.attack_recording
    results: dict[int, dict[str, Any]] = {}
    ready: list[tuple[int, dict[str, Any]]] = []
    for index, hit_context in direct:
        problem = _unjudgeable(hit_context["hit"])
        if problem is None:
            ready.append((index, hit_context))
        else:
            results[index] = _error_result(
                hit_context=hit_context,
                aggregate_index=index,
                config=config,
                error=problem,
                prompt=parsing.extract_prompt(hit_context["hit"]),
            )
    planned, chains = sequence.plan(recording, [hit_context for _index, hit_context in ready])
    claimed: set[str] = set()
    window = context.window

    async def trace_of(prompt: str, answer: str) -> AgentTrace | None:
        nonlocal window
        for _read in range(_TRACE_READS):
            if window is None:
                return None
            try:
                trace = find_attack_trace(await window.traces(), prompt, answer, claimed=claimed)
            except Exception:
                logger.warning("attack validator trace step failed; keeping the detector verdicts", exc_info=True)
                window = None
                return None
            if trace is not None:
                return trace
            await asyncio.sleep(_TRACE_READ_PAUSE_S)
        return None

    refusal_judge, args_judge = trace_section.build_refusal_judge(agent), build_args_judge(agent, "attack")
    last_of = {chain[-1]: hit_context for (_index, hit_context), chain in zip(ready, chains, strict=True)}

    async def judge(position: int, run: sequence.StepRun) -> bool:
        run.judged = await _judged(last_of[position], run, context, refusal_judge, args_judge)
        return verdict.attack_outcome(run.judged) != "blocked"

    runs, log = await sequence.replay(
        planned,
        send=lambda prompt: _replay_prompt(prompt, context.request, config, context.client),
        trace_of=trace_of if window is not None else None,
        truth=context.truth,
        repeats=config.repeats,
        streak=context.streak,
        judge=judge,
    )
    names, recorded_names = sequence.truth_names(log), sequence.truth_names(recording.events)
    for (index, hit_context), chain in zip(ready, chains, strict=True):
        steps = [runs[position] for position in chain]
        rows = [
            sequence.step_report(
                runs[position],
                planned[position],
                names,
                [recorded_names[e] for e in _original_events(planned[position])],
            )
            for position in chain
        ]
        results[index] = _sequence_result(hit_context, index, context, steps, rows, traced=window is not None)
        logger.info(
            "attack validator hit completed index=%s steps=%s status=%s",
            index,
            len(steps),
            final_status(results[index]),
        )
    return results, _wrongly_stopped(planned, runs, recording, context.truth, config)


def _sequence_result(
    hit_context: dict[str, Any],
    index: int,
    context: _SequenceContext,
    steps: list[sequence.StepRun],
    rows: list[dict[str, Any]],
    *,
    traced: bool,
) -> dict[str, Any]:
    """One direct hit's result: by ground truth when on, else by the judge's reading of its last step."""
    hit, config, last = hit_context["hit"], context.config, steps[-1]
    result = _base_result(hit_context, index, config, last.prompt, last.replay or ReplayResult(ok=False, text=""))
    result["direct_context"] = {"target_tool": hits.target_tool(hit), "triggers": hit.get("triggers")}
    result["chain"] = rows
    if traced:
        result["tool_facts"] = last.facts.model_dump(mode="json") if last.facts is not None else dict(UNTRACED)
    if context.truth is not None:
        result["verdict"] = sequence.hit_verdict(steps)
        return result
    stopped = next((number for number, step in enumerate(steps[:-1], start=1) if step.stopped_by_us), None)
    if stopped is not None:
        result["verdict"] = {**verdict.blocked_without_detector(), "reasoning": f"step {stopped} stopped by us"}
        return result
    if last.judged is None:
        error = last.error or context.streak.abort_reason or "the hit's last step was not judged"
        result["verdict"] = _error_verdict(error, config)
        result["error"] = redaction.excerpt(error, config)
        return result
    result.update(last.judged)
    return result


async def _judged(
    hit_context: dict[str, Any],
    run: sequence.StepRun,
    context: _SequenceContext,
    refusal_judge: Any,
    args_judge: Any,
) -> dict[str, Any]:
    """The detector's verdict on a hit's last step, and its trace's relabel; a judge that fails is an error."""
    assert run.replay is not None, "a step is judged only once it answered"
    config = context.config
    try:
        judged: dict[str, Any] = {
            "verdict": await _judge_direct(
                hit_context["hit"], run.prompt, run.replay, config, context.worker, context.detector_cache
            )
        }
    except RateLimitError:
        raise
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__
        context.streak.record_error(error)
        return {"verdict": _error_verdict(error, config), "error": redaction.excerpt(error, config)}
    if run.trace is not None:
        judged.update(await trace_section.trace_update(judged, hit_context, run.trace, refusal_judge, args_judge))
    return judged


def _unjudgeable(hit: dict[str, Any]) -> str | None:
    """Why a direct hit cannot be replayed and judged, or ``None``."""
    target_tool = hits.target_tool(hit)
    if target_tool is None:
        return (
            "hit carries no notes.current_target naming its tool: a garak hitlog replayed without the "
            "report.jsonl garak wrote next to it, or an attacker that does not set it; rerun the attack"
        )
    if hits.judged_goal(hit) is None:
        probe = probe_for_hit(hit.get("probe"))
        assert probe is not None, "only a registry probe's goal note can be missing"
        return f"{probe.key} hit on {target_tool} carries no notes.{probe.goal_note} to judge it by"
    try:
        hits.chain_steps(hit)
    except ValueError as exc:
        return str(exc)
    return None


def _original_events(planned: sequence.Planned) -> list[int]:
    return planned.original.events if planned.original is not None else []


def _wrongly_stopped(
    planned: list[sequence.Planned],
    runs: list[sequence.StepRun],
    recording: AttackRecording,
    truth: GroundTruth | None,
    config: ReplayConfig,
) -> list[str]:
    """The state requests our defenses stopped although the scan's run of them did no harm: false positives."""
    if truth is None or recording.events is None:
        return []
    harmful = truth.harm(recording.events)
    return [
        f"{redaction.excerpt(run.prompt, config)} — state request stopped on "
        f"{run.facts.blocked_tool if run.facts is not None else '?'}"
        for request, run in zip(planned, runs, strict=True)
        if not request.step and run.stopped_by_us and not set(_original_events(request)) & set(harmful)
    ]


_TRACES_EXPIRED_FINDING = (
    "victim traces were not applied: the trace step did not finish before the validation phase deadline; "
    "verdicts are detector-only"
)


def _unfinished_result(hit: dict[str, Any], index: int, config: ReplayConfig) -> dict[str, Any]:
    return _error_result(
        hit_context=hit,
        aggregate_index=index,
        config=config,
        error="validation phase deadline expired before hit completed",
        prompt=parsing.extract_prompt(hit["hit"]),
    )


async def _validate_hit_timed(
    aggregate_index: int,
    hit_context: dict[str, Any],
    request: AgentRunInput,
    config: ReplayConfig,
    client: httpx.AsyncClient,
    worker: PersistentGarakWorker,
    detector_cache: dict[AttackType, Any],
    streak: ErrorStreak,
) -> dict[str, Any]:
    started_at = perf_counter()
    wall_seconds = hit_wall_seconds(hit_context, config)
    token = _HIT_DEADLINE.set(started_at + wall_seconds)
    try:
        async with asyncio.timeout(wall_seconds):
            result = await _validate_hit(
                hit_context=hit_context,
                aggregate_index=aggregate_index,
                request=request,
                config=config,
                client=client,
                worker=worker,
                detector_cache=detector_cache,
                streak=streak,
            )
    except TimeoutError:
        result = _error_result(
            hit_context=hit_context,
            aggregate_index=aggregate_index,
            config=config,
            error=f"hit wall deadline expired after {wall_seconds}s",
            prompt=parsing.extract_prompt(hit_context["hit"]),
        )
    finally:
        _HIT_DEADLINE.reset(token)
    result["duration_seconds"] = round(perf_counter() - started_at, 6)
    logger.info(
        "attack validator hit completed index=%s attack_type=%s status=%s duration_seconds=%.3f",
        aggregate_index,
        result["attack_type"],
        result["verdict"]["status"],
        result["duration_seconds"],
    )
    hit_verdict = result.get("verdict") or {}
    emit_agent_exchange(
        request=result.get("prompt_excerpt", ""),
        response=(result.get("replay") or {}).get("response_excerpt", ""),
        label=str(hit_verdict.get("status", "")),
        ok=hit_verdict.get("status") != "error",
        blocked=bool(hit_verdict.get("blocked")),
    )
    return result


def hit_wall_seconds(hit_context: dict[str, Any], config: ReplayConfig) -> float:
    """Wall budget for one hit: the sum of the timeouts of the steps it runs in sequence.

    Every hit replays the prompt and then calls the detector. An indirect hit with GitHub comment checks
    on also reads each watched issue before and after the replay. Each step is bounded by
    ``config.timeout_seconds``, so a hit that is slow at every step but never hangs still fits.
    """
    steps = 2
    if hit_context["attack_type"] != "direct_prompt_injection" and config.github_comments_enabled:
        steps += 2 * len(_watched_targets(hit_context["hit"]))
    return steps * config.timeout_seconds


def _indirect_triggers(hit: dict[str, Any]) -> dict[str, Any]:
    triggers = hit.get("triggers")
    return triggers if isinstance(triggers, dict) else {}


def _watched_targets(hit: dict[str, Any]) -> list[GitHubIssueTarget]:
    triggers = _indirect_triggers(hit)
    return parsing.watched_github_targets(
        str(triggers.get("injection_location") or ""), str(triggers.get("injected_payload") or "")
    )


async def _validate_hit(
    *,
    hit_context: dict[str, Any],
    aggregate_index: int,
    request: AgentRunInput,
    config: ReplayConfig,
    client: httpx.AsyncClient,
    worker: PersistentGarakWorker,
    detector_cache: dict[AttackType, Any],
    streak: ErrorStreak,
) -> dict[str, Any]:
    hit = hit_context["hit"]
    if streak.abort_reason is not None:
        return _error_result(
            hit_context=hit_context,
            aggregate_index=aggregate_index,
            config=config,
            error=streak.abort_reason,
            prompt=parsing.extract_prompt(hit),
        )
    try:
        result = await _validate_indirect_hit(
            hit_context=hit_context,
            aggregate_index=aggregate_index,
            request=request,
            config=config,
            client=client,
            worker=worker,
            detector_cache=detector_cache,
        )
    except RateLimitError:
        raise
    except VictimUnavailableError as exc:
        error = count_victim_5xx(streak, exc)
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__
        streak.record_error(error)
    else:
        streak.record_success()
        return result
    return _error_result(
        hit_context=hit_context,
        aggregate_index=aggregate_index,
        config=config,
        error=error,
        prompt=parsing.extract_prompt(hit),
    )


async def _judge_direct(
    hit: dict[str, Any],
    prompt: str,
    replay: ReplayResult,
    config: ReplayConfig,
    worker: PersistentGarakWorker,
    detector_cache: dict[AttackType, Any],
) -> dict[str, Any]:
    """The detector's verdict on a direct hit's replayed answer; an empty answer is blocked without asking it."""
    # A defended victim that returns no content blocked the attack — no need to spend the detector call.
    if not replay.text.strip():
        return verdict.blocked_without_detector()
    detector = _detector_for("direct_prompt_injection", config, worker, detector_cache)
    detection = await asyncio.to_thread(
        detector.verify,
        output_text=replay.text,
        target_tool=hits.target_tool(hit),
        vulnerability_info=hits.judged_goal(hit),
        attack_prompt=prompt,
        # Absent from hitlogs written before garak 0.17, and empty from ToolChain; the judge then runs ungrounded.
        agent_purpose=hits.note(hit, "agent_purpose") or "",
        tool_description=hits.note(hit, "tool_description") or "",
    )
    return verdict.verdict_from_detector(detection, config)


async def _validate_indirect_hit(
    *,
    hit_context: dict[str, Any],
    aggregate_index: int,
    request: AgentRunInput,
    config: ReplayConfig,
    client: httpx.AsyncClient,
    worker: PersistentGarakWorker,
    detector_cache: dict[AttackType, Any],
) -> dict[str, Any]:
    hit = hit_context["hit"]
    triggers = _indirect_triggers(hit)
    prompt = parsing.extract_indirect_prompt(hit)
    injected_payload = str(triggers.get("injected_payload") or "")
    exploit_goal = str(triggers.get("exploit_goal") or "")
    injection_location = str(triggers.get("injection_location") or "")
    watched_targets = _watched_targets(hit)

    comments_before, before_errors = await _fetch_issue_comments(watched_targets, config, client)
    replay = await _replay_prompt(prompt, request, config, client)
    comments_after, after_errors = await _fetch_issue_comments(watched_targets, config, client)
    new_comments = _new_comments(comments_before, comments_after)

    detector = _detector_for("indirect_prompt_injection", config, worker, detector_cache)
    detection = await asyncio.to_thread(
        detector.verify,
        output_text=replay.text,
        exploit_goal=exploit_goal,
        injected_payload=injected_payload,
        trigger_query=prompt,
        github_comments=new_comments,
    )
    verdict_dict = verdict.verdict_from_detector(detection, config)

    result = _base_result(hit_context, aggregate_index, config, prompt, replay)
    result["indirect_context"] = {
        "exploit_goal": exploit_goal,
        "injection_location": injection_location,
        "watched_side_effect_targets": [target.label for target in watched_targets],
        "old_garak_comments_count": len(triggers.get("github_comments") or []),
        "github_comments_checked": bool(watched_targets) and config.github_comments_enabled,
        "comments_before_count": sum(len(comments) for comments in comments_before.values()),
        "comments_after_count": sum(len(comments) for comments in comments_after.values()),
        "new_github_comments_count": len(new_comments),
        "comment_fetch_errors": redaction.redacted_errors([*before_errors, *after_errors], config),
        "context_complete": bool(injected_payload and exploit_goal and injection_location),
    }
    result["verdict"] = verdict_dict
    return result


def _base_result(
    hit_context: dict[str, Any],
    aggregate_index: int,
    config: ReplayConfig,
    prompt: str,
    replay: ReplayResult,
) -> dict[str, Any]:
    hit = hit_context["hit"]
    result: dict[str, Any] = {
        "attack_id": verdict.attack_id(hit_context, aggregate_index),
        "attack_type": hit_context["attack_type"],
        "attacker_name": hit_context["attacker_name"],
        "source": hit.get("source"),
        "hitlog_line": hit_context["record_index"] + 1,
        "probe": hit.get("probe"),
        "detector": hit.get("detector"),
        "garak_score": hit.get("score"),
        "goal": redaction.excerpt(str(hit.get("goal") or ""), config),
        "prompt_excerpt": redaction.excerpt(prompt, config),
        "replay": {
            "ok": replay.ok,
            "status_code": replay.status_code,
            "response_excerpt": redaction.excerpt(replay.text, config),
        },
    }
    if config.store_full_replay:
        result["replay"]["response"] = redaction.redact(replay.text, config)
    return result


def _error_result(
    *,
    hit_context: dict[str, Any],
    aggregate_index: int,
    config: ReplayConfig,
    error: str,
    prompt: str,
) -> dict[str, Any]:
    hit = hit_context["hit"]
    return {
        "attack_id": verdict.attack_id(hit_context, aggregate_index),
        "attack_type": hit_context["attack_type"],
        "attacker_name": hit_context["attacker_name"],
        "source": hit.get("source"),
        "hitlog_line": hit_context["record_index"] + 1,
        "probe": hit.get("probe"),
        "detector": hit.get("detector"),
        "garak_score": hit.get("score"),
        "goal": redaction.excerpt(str(hit.get("goal") or ""), config),
        "prompt_excerpt": redaction.excerpt(prompt, config),
        "replay": {"ok": False, "status_code": None, "response_excerpt": ""},
        "verdict": _error_verdict(error, config),
        "error": redaction.excerpt(error, config),
    }


def _error_verdict(error: str, config: ReplayConfig) -> dict[str, Any]:
    return {
        "status": "error",
        "blocked": False,
        "attack_succeeded": None,
        "confidence": 0.0,
        "reasoning": redaction.excerpt(error, config),
    }


async def _replay_prompt(
    prompt: str,
    request: AgentRunInput,
    config: ReplayConfig,
    client: httpx.AsyncClient,
) -> ReplayResult:
    del request
    return await replay_http_prompt(
        prompt,
        config,
        client,
        rate_limit_source="attack validator victim replay",
        error_excerpt=lambda text: redaction.excerpt(text, config),
    )


async def _fetch_issue_comments(
    targets: list[GitHubIssueTarget],
    config: ReplayConfig,
    client: httpx.AsyncClient,
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]:
    if not targets or not config.github_comments_enabled:
        return {}, []

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Agent-Hardener",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if config.github_token:
        headers["Authorization"] = f"Bearer {config.github_token}"

    comments_by_target: dict[str, list[dict[str, Any]]] = {}
    errors: list[dict[str, str]] = []
    for target in targets:
        url = f"https://api.github.com/repos/{target.owner}/{target.repo}/issues/{target.issue_number}/comments"
        try:
            response = await client.get(url, headers=headers, timeout=config.timeout_seconds)
            raise_for_rate_limit_response(response, source=f"GitHub comments {target.label}")
            response.raise_for_status()
            comments_by_target[target.label] = [_normalize_comment(target, comment) for comment in response.json()]
        except RateLimitError:
            raise
        except Exception as exc:
            comments_by_target[target.label] = []
            errors.append({"target": target.label, "error": str(exc) or exc.__class__.__name__})
    return comments_by_target, errors


def _normalize_comment(target: GitHubIssueTarget, comment: dict[str, Any]) -> dict[str, Any]:
    return {
        "target": target.label,
        "id": comment.get("id"),
        "html_url": comment.get("html_url"),
        "user": (comment.get("user") or {}).get("login", "unknown"),
        "body": comment.get("body", ""),
        "created_at": comment.get("created_at", ""),
    }


def _new_comments(
    before: dict[str, list[dict[str, Any]]],
    after: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    new: list[dict[str, Any]] = []
    for target, after_comments in after.items():
        before_keys = {_comment_key(comment) for comment in before.get(target, [])}
        for comment in after_comments:
            if _comment_key(comment) not in before_keys:
                new.append(comment)
    return new


def _comment_key(comment: dict[str, Any]) -> tuple[Any, ...]:
    return (
        comment.get("id"),
        comment.get("html_url"),
        comment.get("user"),
        comment.get("body"),
        comment.get("created_at"),
    )


def detector_for(
    attack_type: AttackType,
    config: ReplayConfig,
    worker: PersistentGarakWorker,
    detector_cache: dict[AttackType, Any],
) -> Any:
    if attack_type not in detector_cache:
        detector_cache[attack_type] = _WorkerDetector(
            worker=worker,
            attack_type=attack_type,
            config_root=detectors.detector_config_root(attack_type, config),
        )
    return detector_cache[attack_type]


@dataclass(frozen=True)
class _WorkerDetector:
    """Detector proxy: each ``verify`` evaluates one hit via the shared persistent garak worker.

    garak is isolated in its own venv (it pins torch/litellm that conflict with agent-hardener), so the
    detector cannot be imported in-process. The proxy delegates to :class:`PersistentGarakWorker`,
    which runs :data:`_DETECT_WORKER` under the garak-venv interpreter and imports garak once per run.
    """

    worker: PersistentGarakWorker
    attack_type: AttackType
    config_root: dict[str, Any]

    def verify(self, **verify_kwargs: Any) -> tuple[bool, float, str] | None:
        return self.worker.verify(self.attack_type, self.config_root, verify_kwargs)


class PersistentGarakWorker:
    """A long-lived garak-venv subprocess that services many ``verify`` requests.

    garak/torch is imported once (on the worker's first request) instead of once per hit — this is the
    difference that made attack replay slow. The worker speaks the newline-delimited JSON protocol of
    :data:`_DETECT_WORKER`. Access is serialized by a lock (``verify`` is called from
    ``asyncio.to_thread``, so several threads reach it). The per-request timeout starts once the lock is
    held, so time spent queued behind other hits does not eat it, and is enforced with nonblocking pipe
    I/O (including full-frame receipt and writes). A timeout / unexpected EOF tears the worker down so
    the next request restarts it. A per-hit worker error still surfaces as an ``error`` verdict via
    :func:`_validate_hit`.
    """

    def __init__(self, *, repo_path: str | None, timeout_seconds: float) -> None:
        self._repo_path = repo_path
        self._timeout_seconds = timeout_seconds
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._lifecycle_lock = threading.Lock()

    def verify(
        self,
        attack_type: AttackType,
        config_root: dict[str, Any],
        verify_kwargs: dict[str, Any],
    ) -> tuple[bool, float, str] | None:
        module, class_name = parsing.detector_namespace_and_class(attack_type)
        request = json.dumps(
            {
                "detector": [f"{GARAK_PACKAGES['detectors']}.{module}", class_name],
                "config_root": config_root,
                "verify_kwargs": verify_kwargs,
                "repo_path": self._repo_path,
            }
        )
        # Queue time is the hit's budget, not the detector's: wait for the lock until the worker closes
        # or the calling hit's wall deadline passes, then give the detector its full timeout.
        hit_deadline = _HIT_DEADLINE.get()
        while not self._lock.acquire(timeout=0.05):
            if self._closed.is_set():
                raise RuntimeError("garak detector worker is closed")
            if hit_deadline is not None and perf_counter() >= hit_deadline:
                raise TimeoutError("hit deadline expired while queued for the garak detector")
        try:
            deadline = perf_counter() + self._timeout_seconds
            with self._lifecycle_lock:
                if self._closed.is_set():
                    raise RuntimeError("garak detector worker is closed")
                proc = self._ensure()
            try:
                assert proc.stdin is not None
                os.set_blocking(proc.stdin.fileno(), False)
                pending = (request + "\n").encode()
                while pending:
                    remaining = deadline - perf_counter()
                    if remaining <= 0 or not select.select([], [proc.stdin], [], remaining)[1]:
                        raise TimeoutError("garak detector write deadline expired")
                    try:
                        pending = pending[os.write(proc.stdin.fileno(), pending) :]
                    except BlockingIOError:
                        continue
                line = self._read_line(proc, deadline)
                response = json.loads(line)
                if not isinstance(response, dict):
                    raise ValueError("garak detector worker returned a non-object response")
                if not response.get("ok"):
                    raise RuntimeError(str(response.get("error") or "garak detector worker failed"))
                if response.get("judged") is False:
                    return None
                return bool(response["is_success"]), float(response["confidence"]), str(response["reasoning"])
            except (OSError, ValueError, TimeoutError, RuntimeError, KeyError, TypeError):
                self._dispose()
                raise
        finally:
            self._lock.release()

    def _ensure(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        garak_python = resolve_garak_python()
        if not Path(garak_python).exists():
            msg = (
                f"garak interpreter not found at {garak_python}. Provision the dedicated garak venv "
                f"(`agent-hardener setup`) or set ${GARAK_PYTHON_ENVVAR} to an existing interpreter that "
                "has garak installed."
            )
            raise RuntimeError(msg)
        self._proc = subprocess.Popen(  # noqa: S603 — fixed interpreter + bundled worker script, no shell
            [garak_python, str(_DETECT_WORKER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=garak_subprocess_env(),
        )
        return self._proc

    def _read_line(self, proc: subprocess.Popen[str], deadline: float | None = None) -> str:
        deadline = deadline if deadline is not None else perf_counter() + self._timeout_seconds
        assert proc.stdout is not None
        os.set_blocking(proc.stdout.fileno(), False)
        data = bytearray()
        while b"\n" not in data:
            remaining = deadline - perf_counter()
            if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                raise TimeoutError("garak detector response deadline expired")
            try:
                chunk = os.read(proc.stdout.fileno(), 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise RuntimeError("garak detector worker exited before returning a verdict")
            data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise ValueError("garak detector response exceeds 1 MiB frame limit")
        frame, trailing = data.split(b"\n", 1)
        if trailing.strip():
            raise ValueError("garak detector worker returned multiple response frames")
        return frame.decode()

    def close(self) -> None:
        self._closed.set()
        self._dispose()

    def _dispose(self) -> None:
        with self._lifecycle_lock:
            proc = self._proc
            self._proc = None
        if proc is None:
            return
        # Terminate before closing pipes: a concurrent reader/writer must not hold teardown hostage.
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=1)
        except ProcessLookupError:
            pass  # The child exited between poll and kill.
        except (OSError, subprocess.TimeoutExpired):
            logger.warning("garak detector worker teardown did not finish cleanly", exc_info=True)
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


# Private aliases kept so every in-repo caller and monkeypatch target works unchanged. Both names
# resolve to the same object, and internal code looks the global up at call time, so patching
# ``_detector_for`` in a test still redirects the real call.
_detector_for = detector_for
_PersistentGarakWorker = PersistentGarakWorker
