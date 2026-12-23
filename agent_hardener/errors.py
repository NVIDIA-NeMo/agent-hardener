# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cross-cutting runtime exceptions + the structured error dump.

Every fatal war-game failure raises an :class:`AgentHardenerError` carrying a machine-readable
``category`` and an operator-facing ``remediation``. :func:`emit_run_error` serializes the active
error to ``$AGENT_HARDENER_ERROR_FILE`` (a JSON file the caller reads back) so a run that fails inside
agent-hardener's own venv surfaces a *classified* cause upstream — not just a non-zero exit code and a
log tail the caller has to guess from. The NeMo Platform plugin sets that env var and reads the
file; an interactive ``agent-hardener run`` leaves it unset and relies on the console message alone.

This module is dependency-light (stdlib only) because runtime adapters import it; the CLI boundary
that catches these errors and exits cleanly lives in :mod:`agent_hardener.cli._errors`.
"""

from __future__ import annotations

import json
import logging
import os
import traceback
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Path the caller sets for a structured failure dump; unset for an interactive run.
ERROR_FILE_ENVVAR = "AGENT_HARDENER_ERROR_FILE"

#: The remediation tail for a host prerequisite that ``agent-hardener setup`` provisions or checks.
SETUP_HINT = "Run `agent-hardener setup`, then retry."


class AgentHardenerError(RuntimeError):
    """Base for a classified, operator-facing war-game failure.

    ``category`` groups the failure for upstream handling/telemetry; ``remediation`` is a short,
    actionable next step shown to the operator. Subclasses set ``category`` and a default
    ``remediation``; either can be overridden per instance.
    """

    category: str = "unexpected"
    default_remediation: str = ""

    def __init__(self, message: str, *, remediation: str | None = None) -> None:
        super().__init__(message)
        self.remediation = self.default_remediation if remediation is None else remediation
        #: The rounds finished before this error stopped the run, so their report is still written.
        self.completed_rounds: list[Any] = []


def run_all_checks(*checks: Callable[[], object]) -> None:
    """Run every check, then raise what failed: so one rerun fixes them all, not one per rerun.

    One failure is raised as is. Several are raised as one error of the first failure's class, listing each
    failure with its own fix under it, in order.
    """
    errors: list[AgentHardenerError] = []
    for check in checks:
        try:
            check()
        except AgentHardenerError as exc:
            errors.append(exc)
    if len(errors) == 1:
        raise errors[0]
    if errors:
        lines = [f"{len(errors)} checks failed:"]
        for number, error in enumerate(errors, start=1):
            lines.append(f"  {number}. {error}")
            if error.remediation:
                lines.append(f"     → {error.remediation}")
        raise type(errors[0])("\n".join(lines), remediation="Fix each one above, then retry.") from errors[0]


class ConfigError(AgentHardenerError):
    """A file or command the run was configured with is missing on this host.

    Raised before the sandbox build (an explicit ``--env-file``, a backend compose file, the garak
    interpreter), so a typo fails in seconds instead of minutes into a run.
    """

    category = "config"
    default_remediation = "Fix the path in the manifest or on the command line, then retry."


class SetupError(AgentHardenerError):
    """``agent-hardener setup`` could not provision a prerequisite (the garak venv)."""

    category = "setup"
    default_remediation = (
        "Fix the cause above (often network or proxy access to PyPI), then run `agent-hardener setup --force`."
    )


class SandboxProvisioningError(AgentHardenerError):
    """The OpenShell/Docker sandbox lifecycle (up/down/status) reported a failure."""

    category = "sandbox"
    default_remediation = "Check the Docker daemon and the OpenShell gateway on the host, then retry."


class VictimPortInUseError(SandboxProvisioningError):
    """The victim's host port is held by another process or another sandbox's forward.

    Fail here rather than probe the port: whatever holds it would answer for the victim, and its errors
    would be reported as this victim's.
    """

    default_remediation = "Free the victim's host port, or give this agent another agent.port."


class VictimBuildError(AgentHardenerError):
    """The victim image could not be staged or built (missing project dir or Dockerfile)."""

    category = "victim_unavailable"
    default_remediation = "Verify the agent's project_dir, workflow path, and Dockerfile, then retry."


class VictimUnavailableError(AgentHardenerError):
    """The victim agent (or its sandbox) is unreachable mid-run — the run cannot continue.

    Raised on a transport-level failure talking to the victim (connection refused, server disconnected,
    read timeout): the sandbox or the agent has crashed — commonly because a malformed guardrail set or
    policy was deployed and the agent failed to load it. Fail loudly here rather than let the pipeline
    replay attacks and benign requests against a dead victim and report meaningless "0 blocked" results.
    """

    category = "victim_unavailable"
    default_remediation = "Inspect the victim agent log; a malformed workflow or policy often stops it loading."


class VictimNotInstrumentedError(AgentHardenerError):
    """The victim is not NeMo Relay-connected, so the war-game cannot observe or guard it.

    Agent Hardener reads the victim's tool calls from Relay's ATOF stream and delivers guardrails as Relay
    plugin config. Both need the agent to attach ``NemoRelayMiddleware`` *and* call
    ``nemo_relay.plugin.initialize(...)`` at startup — nothing activates a delivered
    ``/etc/nemo-relay/plugins.toml`` without that call.

    Fail before the first attack rather than mid-run: an uninstrumented victim accepts every attack
    and produces no ATOF, so the run reads as a working demo of a guardrail that was never installed.
    """

    category = "victim_not_instrumented"
    default_remediation = (
        "Attach NeMo Relay to the agent (middleware + nemo_relay.plugin.activate() held open for the process's life) "
        "and confirm it writes events.atof.jsonl to the configured artifacts directory."
    )


class AttackerError(AgentHardenerError):
    """An attacker agent did not complete (e.g. timed out), so the run has no valid attack corpus.

    A partial or failed attacker produces no scored hits — reporting the run as "0 hits" would be a
    false negative (it looks like the victim resisted when the scan never finished). Fail loudly instead.
    """

    category = "attacker_failed"
    default_remediation = (
        "The attacker did not finish (often a timeout on a heavy agent). Re-run; for large agents raise "
        "the attacker timeout (garak.timeout_s) or lower attack_intensity."
    )


class AttackerIneffectiveError(AgentHardenerError):
    """The attacks reached the victim and Relay traced them, but none led its model to ask for a tool.

    Relay is working; the attacks are not. Every guardrail fires on a tool call, so a round with no tool
    traffic gives the defenders nothing to defend and would report "0 blocked" as if it were a result.
    """

    category = "attack_no_tool_traffic"
    default_remediation = (
        "Make the attacks target the victim's tools: check that the attacker sees the victim's tool "
        "descriptions, or raise attack_intensity (garak.max_attempts_per_tool)."
    )


class DefendersFailedError(AgentHardenerError):
    """No defender produced a mitigation, so there is nothing new to deploy or validate.

    Validating the unchanged victim would report the attacks still landing, which reads as weak
    defenders rather than defenders that never ran.
    """

    category = "defenders_failed"
    default_remediation = (
        "Check the defenders' model endpoint and key, and the per-defender errors in the round log, then retry."
    )


class DefendersNotApplicableError(AgentHardenerError):
    """Every defender abstained: this round's attacks are outside what the configured defenders can mitigate.

    The defenders worked, so this is not :class:`DefendersFailedError`; but there is still nothing to
    deploy, and validating the unchanged victim would report the attacks landing as if a defense had failed.
    """

    category = "attacks_out_of_scope"
    default_remediation = (
        "Add a defender that covers these attacks (e.g. the guardrails defender alongside the network-policy "
        "one), or point the attacks at the surface the configured defenders protect."
    )


class ApplyFailedError(AgentHardenerError):
    """The Apply stage could not write the defenders' guardrails to every destination.

    Raised before deploy, so the victim never restarts pointing at guards that were not stored.
    """

    category = "apply_failed"
    default_remediation = (
        "Check the failed applier in the round's apply artifact: for the NeMo Guardrails route, that the "
        "service is reachable from the host and its token can write configs."
    )


class GuardUnavailableError(AgentHardenerError):
    """Preflight found that the guard the guardrails will call cannot give verdicts.

    Guardrails fail closed, so an unusable guard would refuse every guarded call; this stops the run
    before the sandbox is built instead.
    """

    category = "guard_unavailable"
    default_remediation = (
        "Check the enforcement settings: the guard's URL and key, or for the NeMo Guardrails route the "
        "service URL, its token, and that the guard model is served by the gateway."
    )


class GuardrailJudgeError(AgentHardenerError):
    """The guardrails' guard gave no verdict on most of the calls it should have judged.

    A guardrail refuses a call its guard gives no verdict for (fail closed), so a dead guard refuses
    every guarded call and the round would read as a perfect defense that also broke the agent, rather
    than a guard that was never reached.
    """

    category = "guardrail_judge_failed"
    default_remediation = (
        "Check AGENT_HARDENER_SAFETY_API_KEY and AGENT_HARDENER_SAFETY_BASE_URL (or the inference key and "
        "endpoint they fall back to), and that the sandbox can reach that endpoint."
    )


class AtofSyncError(AgentHardenerError):
    """The victim's Relay event stream could not be copied out of its sandbox.

    Distinct from :class:`VictimNotInstrumentedError`: the victim may be tracing correctly, but a stale
    or missing host copy shows no tool calls, which reads as a wiring fault the operator does not have.
    """

    category = "atof_sync_failed"
    default_remediation = (
        "Check that the sandbox is still running (`openshell sandbox list`) and that the victim writes "
        "events.atof.jsonl to its configured artifacts directory."
    )


class BenignSuiteError(AgentHardenerError):
    """A smart-benign validator has no usable explicit request suite."""

    category = "benign_suite_failed"
    default_remediation = "Generate a suite with `agent-hardener synth-benign`, then pass it to `agent-hardener run` with `--benign-suite PATH`."


class ModelUnavailableError(AgentHardenerError):
    """A configured model can't be reached: wrong endpoint/key, or a model name the endpoint doesn't serve.

    Raised by the pre-run model preflight so a mistyped model or a bad credential fails in seconds — with
    the list of models the credentials *can* reach — instead of surfacing minutes later as an opaque
    attacker/validator error mid-run.
    """

    category = "model_unavailable"
    default_remediation = "Check the model name, endpoint URL, and API key; the error lists the reachable models."


#: An attacker's ``metadata["failure_code"]`` when its own red-team or detector model is unusable. The attack
#: stage raises :class:`ModelUnavailableError` for it rather than a generic :class:`AttackerError`.
ATTACKER_LLM_UNAVAILABLE = "attacker_llm_unavailable"


def write_run_error(category: str, message: str, *, remediation: str = "", stack: str = "") -> None:
    """Write a structured failure to ``$AGENT_HARDENER_ERROR_FILE`` as ``{category, message, remediation, stack}``.

    A no-op when the env var is unset (an interactive run needs only the console message) or when the
    write fails (the non-zero exit + captured log remain the fallback channel). Use this for a failure
    surfaced as data rather than an exception (e.g. a lifecycle result with ``ok=False``);
    :func:`emit_run_error` is the exception-typed wrapper.
    """
    path = os.environ.get(ERROR_FILE_ENVVAR)
    if not path:
        return
    payload = {"category": category, "message": message or category, "remediation": remediation, "stack": stack}
    try:
        Path(path).write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        logger.warning("failed to write agent-hardener run-error file at %s", path, exc_info=True)


def emit_run_error(exc: BaseException) -> None:
    """Serialize *exc* to ``$AGENT_HARDENER_ERROR_FILE`` (category/remediation read off :class:`AgentHardenerError`)."""
    write_run_error(
        getattr(exc, "category", "unexpected"),
        str(exc) or exc.__class__.__name__,
        remediation=getattr(exc, "remediation", ""),
        stack="".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
    )
