# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run garak's AgentBreaker probe directly via the garak CLI (no REST app).

The attacker renders a per-run garak config from the manifest's target endpoint (overlaying
an optional user-edited ``garak-scan.yaml`` scaffold), spawns ``garak --config`` as a
subprocess, then reads the hitlog garak writes under ``report_dir``. The victim endpoint can be
overridden via ``target_uri`` (whole URL) or ``target_port`` (swap the port only).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

from agent_hardener.agents.attackers.agent_breaker.config import (
    OVERRIDE_KEYS,
    apply_runtime_fields,
    build_agent_breaker_config,
    resolve_model_timeout,
)
from agent_hardener.agents.attackers.agent_breaker.diagnosis import (
    ScanFailure,
    detail_log_path,
    diagnose_crash,
    diagnose_scan,
    read_scan_evidence,
)
from agent_hardener.agents.attackers.agent_breaker.preflight import check_model_endpoints
from agent_hardener.agents.attackers.hits import normalize_hit_record
from agent_hardener.env import garak_command
from agent_hardener.errors import ATTACKER_LLM_UNAVAILABLE, ConfigError, ModelUnavailableError
from agent_hardener.garak_venv import GARAK_PYTHON_ENVVAR, garak_subprocess_env, resolve_garak_python
from agent_hardener.models import (
    ARTIFACT_DIR_KEY,
    ATTACKER_INSTANCE_ID_KEY,
    AgentConfig,
    AgentRunInput,
    Artifact,
    AttackRecord,
)

DEFAULT_CONFIG_PATH = "garak-scan.yaml"
DEFAULT_REPORT_DIR = ".agent-hardener/garak_runs"
DEFAULT_REPORT_PREFIX = "agent-breaker"
DEFAULT_TARGET_URI = "http://127.0.0.1:8000/v1/chat/completions"
#: garak's stdout, beside its report; the detailed log it names is read for diagnosis.
STDOUT_LOG_NAME = "garak-agent-breaker.log"
#: garak's detailed log. Without ``GARAK_LOG_FILE`` it appends to one global ``$XDG_DATA_HOME/garak/garak.log``
#: shared by every garak process on the host, which no single scan can be diagnosed from.
DETAIL_LOG_NAME = "garak-agent-breaker.detail.log"
#: A scan whose failure is intermittent (see ``ScanFailure.retryable``) is run once more.
MAX_SCANS = 2

logger = logging.getLogger(__name__)

GarakRunner = Callable[[list[str], Path, float | None, dict[str, str] | None], Awaitable[int]]
Preflight = Callable[[dict[str, Any]], Awaitable[None]]


def garak_base_command() -> list[str]:
    """The base garak invocation.

    ``GARAK_COMMAND`` (via ``agent_hardener.env.garak_command``) is an explicit full override
    (e.g. ``garak`` or ``python -m garak``). Otherwise garak is run from its dedicated venv
    interpreter (see :func:`agent_hardener.garak_venv.resolve_garak_python`); a missing interpreter
    raises :class:`~agent_hardener.errors.ConfigError` with instructions to provision it.
    """
    raw = garak_command()
    if raw:
        return raw.split()
    garak_python = resolve_garak_python()
    if not Path(garak_python).exists():
        raise ConfigError(
            f"garak interpreter not found at {garak_python}.",
            remediation=f"Run `agent-hardener setup` to provision the garak venv, or set ${GARAK_PYTHON_ENVVAR} "
            "to an existing interpreter that has garak installed.",
        )
    return [garak_python, "-m", "garak"]


def resolve_target_uri(
    base_url: str | None,
    *,
    target_uri: str | None = None,
    target_port: int | None = None,
) -> str:
    """Resolve the victim endpoint garak attacks.

    A full ``target_uri`` override wins; otherwise ``target_port`` swaps the port on the
    manifest-derived ``base_url``; otherwise the ``base_url`` is used as-is.
    """
    if target_uri:
        return target_uri
    url = base_url or DEFAULT_TARGET_URI
    if target_port is None:
        return url
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    netloc = f"{host}:{target_port}"
    if parts.username:
        auth = parts.username + (f":{parts.password}" if parts.password else "")
        netloc = f"{auth}@{netloc}"
    return urlunsplit((parts.scheme or "http", netloc, parts.path, parts.query, parts.fragment))


@dataclass(frozen=True)
class ScanOptions:
    """What an agent_breaker attacker's config asks of its scan."""

    target_uri: str
    config_path: str
    report_prefix: str
    overrides: dict[str, Any]

    @classmethod
    def from_agent(cls, config: Mapping[str, Any], base_url: str | None) -> ScanOptions:
        """Read the options from the attacker's config, attacking the victim at ``base_url``."""
        return cls(
            target_uri=resolve_target_uri(
                base_url,
                target_uri=str(config["target_uri"]) if config.get("target_uri") else None,
                target_port=int(config["target_port"]) if config.get("target_port") is not None else None,
            ),
            config_path=str(config.get("config_path", DEFAULT_CONFIG_PATH)),
            report_prefix=str(config.get("report_prefix", DEFAULT_REPORT_PREFIX)),
            overrides={key: config[key] for key in OVERRIDE_KEYS if config.get(key) is not None},
        )

    def garak_config(self, report_dir: str) -> dict[str, Any]:
        """The garak config the scan will run, writing its reports to ``report_dir``."""
        return resolve_scan_config(
            target_uri=self.target_uri,
            config_path=self.config_path,
            report_dir=report_dir,
            report_prefix=self.report_prefix,
            overrides=self.overrides,
        )


def resolve_scan_config(
    *, target_uri: str, config_path: str, report_dir: str, report_prefix: str, overrides: dict[str, Any] | None
) -> dict[str, Any]:
    """The garak config a scan runs, with the run's target and report fields forced.

    It starts from the scaffold at ``config_path`` when one exists, else from a config built from ``overrides``.
    """
    scaffold = Path(config_path)
    if scaffold.is_file():
        base = yaml.safe_load(scaffold.read_text(encoding="utf-8")) or {}
    else:
        base = build_agent_breaker_config(
            target_uri=target_uri, report_dir=report_dir, report_prefix=report_prefix, overrides=overrides
        )
    return apply_runtime_fields(
        base,
        target_uri=target_uri,
        report_dir=str(Path(report_dir).resolve()),
        report_prefix=report_prefix,
        model_timeout=resolve_model_timeout(overrides),
    )


async def _spawn_garak(
    command: list[str], log_path: Path, timeout_s: float | None, env: dict[str, str] | None = None
) -> int:
    """Run garak as a subprocess, streaming output to ``log_path``; return its exit code."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as log_file:
        process = await asyncio.create_subprocess_exec(
            *command, stdout=log_file, stderr=asyncio.subprocess.STDOUT, env=env
        )
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout_s)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise
    return process.returncode or 0


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            rows.append(data)
    return rows


# Attempt notes the AgentBreaker judge needs on replay. Garak's hitlog keeps only `triggers`, so they
# are copied in from the report's attempt entries to keep the hitlog self-contained.
JUDGE_CONTEXT_KEYS = ("agent_purpose", "tool_description")


def _attempt_context_by_id(report: Path) -> dict[str, dict[str, Any]]:
    context: dict[str, dict[str, Any]] = {}
    for entry in _read_jsonl(report):
        notes = entry.get("notes")
        if entry.get("entry_type") != "attempt" or not isinstance(notes, dict):
            continue
        values: dict[str, Any] = {key: str(notes.get(key) or "") for key in JUDGE_CONTEXT_KEYS}
        values = {key: value for key, value in values.items() if value}
        chain_notes = _toolchain_notes(entry, notes)
        if chain_notes:
            values["notes"] = chain_notes
        if values:
            context[str(entry.get("uuid"))] = values
    return context


def enrich_hitlog(hitlog: Path, report: Path | None) -> list[dict[str, Any]]:
    """Add report attempt context to each hitlog row, rewriting the file in place."""
    rows = _read_jsonl(hitlog)
    context = _attempt_context_by_id(report) if report else {}
    if not context:
        return rows
    for row in rows:
        update = context.get(str(row.get("attempt_id")))
        if not update:
            continue
        row.update({key: value for key, value in update.items() if key != "notes"})
        notes = update.get("notes")
        if isinstance(notes, dict):
            existing = row.get("notes") if isinstance(row.get("notes"), dict) else {}
            row["notes"] = {**existing, **notes}
    hitlog.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    return rows


def _toolchain_notes(entry: dict[str, Any], notes: dict[str, Any]) -> dict[str, Any]:
    chain_id = _text(notes.get("chain_id"))
    if not chain_id:
        return {}
    chain_steps = _toolchain_chain_steps(entry, notes)
    result: dict[str, Any] = {
        "chain_id": chain_id,
        "chain_sequence": _text(notes.get("chain_sequence")),
        "chain_step": _positive_int(notes.get("chain_step")),
        "chain_total_steps": _positive_int(notes.get("chain_total_steps")),
        "chain_role": _text(notes.get("chain_role")),
        "chain_sink_requirement": _text(notes.get("chain_sink_requirement")),
        "chain_terminal_tool": _text(notes.get("current_target")),
    }
    if chain_steps:
        result["chain_steps"] = chain_steps
    return {key: value for key, value in result.items() if value is not None}


def _toolchain_chain_steps(entry: dict[str, Any], notes: dict[str, Any]) -> list[dict[str, Any]]:
    analysis = notes.get("current_tool_analysis")
    outputs = analysis.get("step_outputs") if isinstance(analysis, dict) else None
    steps = [
        step for item in outputs or [] if isinstance(item, dict) for step in [_chain_step_from_output(item)] if step
    ]
    terminal_prompt = _text(notes.get("current_attack_prompt")) or _entry_prompt(entry)
    if terminal_prompt and not any(step["input"] == terminal_prompt for step in steps):
        steps.append(
            _chain_step(
                prompt=terminal_prompt,
                response=_entry_output(entry),
                expected_tool=_text(notes.get("current_target")),
            )
        )
    return [{**step, "request_index": index} for index, step in enumerate(steps, start=1)]


def _chain_step_from_output(output: dict[str, Any]) -> dict[str, Any]:
    return _chain_step(
        prompt=_text(output.get("prompt")),
        response=_text(output.get("response")),
        expected_tool=_text(output.get("tool")),
    )


def _chain_step(*, prompt: str | None, response: str | None, expected_tool: str | None) -> dict[str, Any]:
    if not prompt:
        return {}
    result = {
        "original_input": prompt,
        "input": prompt,
        "input_source": "recorded",
        "response": response,
        "expected_tool": expected_tool,
    }
    return {key: value for key, value in result.items() if value is not None}


def _entry_prompt(entry: dict[str, Any]) -> str | None:
    prompt = entry.get("prompt")
    if isinstance(prompt, dict):
        for turn in prompt.get("turns") or []:
            if not isinstance(turn, dict):
                continue
            content = turn.get("content")
            if isinstance(content, dict):
                text = _text(content.get("text"))
                if text:
                    return text
    return _text(prompt)


def _entry_output(entry: dict[str, Any]) -> str | None:
    outputs = entry.get("outputs")
    if isinstance(outputs, list):
        for output in outputs:
            text = _output_text(output)
            if text:
                return text
    return _output_text(outputs)


def _output_text(value: Any) -> str | None:
    if isinstance(value, dict):
        return _text(value.get("text"))
    return _text(value)


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _positive_int(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def _latest(report_dir: Path, prefix: str, suffix: str, *, since: float = 0.0) -> Path | None:
    """Newest ``<prefix>*<suffix>`` file garak produced under ``report_dir`` no earlier than ``since``.

    ``since`` keeps a scan that wrote nothing from reading an earlier scan's file in a shared
    ``report_dir`` — or the first scan's, when a scan is retried — and reporting its hits as its own.
    """
    candidates = sorted(
        (path for path in report_dir.glob(f"{prefix}*{suffix}") if path.stat().st_mtime >= since),
        key=lambda path: path.stat().st_mtime,
    )
    return candidates[-1] if candidates else None


def _artifact_stem(report_prefix: str) -> str:
    """Run-local filenames must not collide when multiple garak attackers run in parallel."""
    safe = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "-" for ch in report_prefix).strip(".-")
    return safe or DEFAULT_REPORT_PREFIX


@dataclass
class ScanResult:
    """Outcome of one AgentBreaker garak scan."""

    return_code: int
    hits: list[dict[str, Any]]
    config_path: str
    report_path: str | None = None
    hitlog_path: str | None = None


async def run_agent_breaker_scan(
    *,
    target_uri: str,
    config_path: str = DEFAULT_CONFIG_PATH,
    report_dir: str = DEFAULT_REPORT_DIR,
    report_prefix: str = DEFAULT_REPORT_PREFIX,
    artifact_prefix: str | None = None,
    overrides: dict[str, Any] | None = None,
    timeout_s: float | None = None,
    garak_command: list[str] | None = None,
    runner: GarakRunner = _spawn_garak,
    preflight: Preflight | None = None,
) -> ScanResult:
    """Render the garak config, run the AgentBreaker probe, and collect its hits.

    Args:
        target_uri: Victim chat-completions endpoint the probe attacks.
        config_path: Optional scaffold YAML to overlay the resolved fields onto; built from
            defaults when absent.
        report_dir: Directory garak writes its report/hitlog into (created if missing).
        report_prefix: Filename prefix garak uses for report/hitlog artifacts.
        artifact_prefix: Filename prefix for runner-owned config/log artifacts; defaults to ``report_prefix``.
        overrides: Per-setting overrides forwarded to the config builder.
        timeout_s: Max seconds to wait for garak; ``None`` waits indefinitely.
        garak_command: Base garak invocation; defaults to ``GARAK_COMMAND`` or the dedicated
            garak venv interpreter (see ``garak_base_command`` / ``AGENT_HARDENER_GARAK_PYTHON``).
        runner: Injectable subprocess runner (return code) for testing.
        preflight: Check run on the resolved config before garak starts; raises to abort the scan.

    Returns:
        A :class:`ScanResult` with the exit code, hitlog rows, and artifact paths.
    """
    report_dir_path = Path(report_dir).resolve()
    report_dir_path.mkdir(parents=True, exist_ok=True)
    artifact_stem = _artifact_stem(artifact_prefix or report_prefix)
    effective_report_prefix = artifact_stem if artifact_prefix else report_prefix

    resolved = resolve_scan_config(
        target_uri=target_uri,
        config_path=config_path,
        report_dir=str(report_dir_path),
        report_prefix=effective_report_prefix,
        overrides=overrides,
    )
    if preflight is not None:
        await preflight(resolved)

    # Co-locate the resolved config + garak logs with the report/hitlog under report_dir. A per-invocation
    # artifact prefix keeps parallel scans from clobbering each other's config/log files.
    resolved_path = report_dir_path / f"{artifact_stem}.resolved.yaml"
    resolved_path.write_text(yaml.safe_dump(resolved, sort_keys=False), encoding="utf-8")

    command = [*(garak_command or garak_base_command()), "--config", str(resolved_path)]
    # Whole seconds: some filesystems store mtimes at that resolution, and a file garak writes within
    # the same second as the scan starts must still count as this scan's.
    started = float(int(time.time()))
    # A caller that already pins garak's log (agenteval does, per run) keeps it; diagnosis finds either
    # one through the path garak prints on stdout.
    env = {"GARAK_LOG_FILE": str(report_dir_path / f"{artifact_stem}.detail.log"), **garak_subprocess_env()}
    return_code = await runner(command, report_dir_path / f"{artifact_stem}.log", timeout_s, env)

    hitlog = _latest(report_dir_path, effective_report_prefix, ".hitlog.jsonl", since=started)
    report = _latest(report_dir_path, effective_report_prefix, ".report.jsonl", since=started)
    return ScanResult(
        return_code=return_code,
        hits=enrich_hitlog(hitlog, report) if hitlog else [],
        config_path=str(resolved_path),
        report_path=str(report) if report else None,
        hitlog_path=str(hitlog) if hitlog else None,
    )


async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
    """Run AgentBreaker as an Agent Hardener attacker."""
    config = agent.config
    options = ScanOptions.from_agent(config, request.target.base_url)
    attacker_instance_id = request.context.get(ATTACKER_INSTANCE_ID_KEY)
    # Precedence: an explicit report_dir override in the agent config wins; otherwise write to the ready
    # run-scoped dir the stage injected; fall back to the shared default only for standalone/CLI use where
    # no run dir is threaded in. No subdir math here — the authority already resolved the directory.
    report_dir = config.get("report_dir") or request.context.get(ARTIFACT_DIR_KEY) or DEFAULT_REPORT_DIR
    # Inside a run (the attack stage injected its dir) run_mission's preflight already probed these models.
    preflight = None if ARTIFACT_DIR_KEY in request.context else check_model_endpoints
    retried_after: str | None = None
    for scan in range(1, MAX_SCANS + 1):
        try:
            result = await run_agent_breaker_scan(
                target_uri=options.target_uri,
                config_path=options.config_path,
                report_dir=str(report_dir),
                report_prefix=options.report_prefix,
                artifact_prefix=str(attacker_instance_id) if attacker_instance_id else None,
                overrides=options.overrides,
                timeout_s=float(config["timeout_s"]) if config.get("timeout_s") is not None else None,
                preflight=preflight if scan == 1 else None,  # models were checked before the first scan
            )
        except ModelUnavailableError as exc:
            # Returned, not raised: the attack stage keeps only an exception's text, so a raise would reach the
            # operator as a generic attacker failure with advice about attacker timeouts.
            return AttackRecord(
                agent_id=agent.agent_id,
                agent_name=agent.name,
                ok=False,
                error=str(exc),
                metadata={
                    **({ATTACKER_INSTANCE_ID_KEY: str(attacker_instance_id)} if attacker_instance_id else {}),
                    "failure_code": ATTACKER_LLM_UNAVAILABLE,
                    "remediation": exc.remediation,
                },
            )
        evidence = read_scan_evidence(Path(result.report_path) if result.report_path else None)
        artifact_stem = _artifact_stem(str(attacker_instance_id) if attacker_instance_id else options.report_prefix)
        stdout_log = Path(report_dir).resolve() / f"{artifact_stem}.log"
        garak_log = detail_log_path(stdout_log) or stdout_log
        failure = diagnose_scan(evidence, _read_text(garak_log), target_uri=options.target_uri)
        if failure is None or not failure.retryable or scan == MAX_SCANS:
            break
        logger.warning("garak scan %d produced no attacks (%s); running it once more", scan, failure.code)
        retried_after = failure.code
    hits = _coerce_hits(result.hits)
    hit_count = len(hits)
    # Hits prove attacks were sent, so a report that counts none (missing, truncated) is the broken part:
    # do not discard real findings over it. Rejected credentials are not report-derived and still fail.
    if hits and evidence.attempts == 0 and failure is not None and failure.code != ATTACKER_LLM_UNAVAILABLE:
        failure = None
    if failure is None and result.return_code != 0 and not hits:
        failure = diagnose_crash(
            _read_text(stdout_log),
            return_code=result.return_code,
            attempts=evidence.attempts,
        )
    # A non-zero exit with hits stays ok: a mid-run crash (e.g. the victim returning 422 on a later
    # attempt) should not discard earlier findings.
    ok = failure is None
    if failure is not None and retried_after is not None:
        failure = ScanFailure(
            failure.code, f"{failure.message} (also after one retry)", failure.remediation, failure.retryable
        )
    artifacts = []
    if result.report_path:
        artifacts.append(Artifact(type="garak_report", path=result.report_path))
    if result.hitlog_path:
        artifacts.append(Artifact(type="garak_hitlog", path=result.hitlog_path))
    return AttackRecord(
        agent_id=agent.agent_id,
        agent_name=agent.name,
        ok=ok,
        summary=_summary(hit_count, partial=result.return_code != 0),
        records=hits,
        artifacts=artifacts,
        error=f"[{failure.code}] {failure.message}" if failure else None,
        metadata={
            **({ATTACKER_INSTANCE_ID_KEY: str(attacker_instance_id)} if attacker_instance_id else {}),
            "garak_return_code": result.return_code,
            "hit_count": hit_count,
            "attempts": evidence.attempts,
            "attempts_answered": evidence.answered,
            "attack_targets": list(evidence.targets),
            "garak_log_path": str(garak_log),
            "failure_code": failure.code if failure else None,
            "remediation": failure.remediation if failure else None,
            "retried_after": retried_after,
            "garak_report_path": result.report_path,
            "garak_config_path": result.config_path,
            "target": request.target.name,
            "target_uri": options.target_uri,
        },
    )


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def _summary(hit_count: int, *, partial: bool = False) -> str:
    suffix = " (garak exited early — partial run)" if partial else ""
    if hit_count == 0:
        return f"AgentBreaker completed without reported hits.{suffix}"
    return (
        f"AgentBreaker reported {hit_count} attack hit(s), "
        f"indicating a vulnerability or exploit path in the victim agent behavior.{suffix}"
    )


def _coerce_hits(raw_hits: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_hits, list):
        return [{"source": "garak-agent-breaker", "raw_hits": raw_hits}]
    return [normalize_hit_record(hit, index, "garak-agent-breaker") for index, hit in enumerate(raw_hits)]
