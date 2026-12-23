# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The NeMo Guardrails service as a judge backend: one stored config per guardrail.

Each guardrail becomes a ``self check input`` config whose prompt is the same Yes/No question the
plugin's own LLM judge asks, with ``{{ user_input }}`` where the call goes: the plugin sends the call as
the user message to ``/checks``. The guard model is not stored; the plugin sends it with every check.

The run owns every config it writes, and only those: names start with ``agent-hardener-<run>-``, each
description names the run, and every write is recorded in the run's ``service_configs.json`` before the
run moves on, so a run that crashes later still leaves the full list for cleanup.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import httpx

from agent_hardener.apply.appliers import ApplierOrder, ApplierResult, ApplyInput
from agent_hardener.relay_plugin.judge import JUDGE_SYSTEM_PROMPT, judge_input

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from agent_hardener.apply.guardrail_set import GuardrailSpec
    from agent_hardener.models.enforcement import EnforcementSettings, NemoGuardrailsSettings

CONFIGS_PATH = "/apis/guardrails/v2/workspaces/{workspace}/configs"
INVENTORY_FILENAME = "service_configs.json"
CONFIG_PREFIX = "agent-hardener"

_RETRYABLE = frozenset({408, 429, 500, 502, 503, 504})
_ATTEMPTS = 4
_NAME_RE = re.compile(r"[^a-z0-9-]+")


class ServiceError(RuntimeError):
    """The service refused a request, or could not be reached."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class NemoGuardrailsClient:
    """The configs API of one workspace, from the host."""

    def __init__(
        self,
        settings: NemoGuardrailsSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.workspace = settings.workspace
        headers = {"Accept": "application/json"}
        if token := os.environ.get(settings.token_env):
            headers["Authorization"] = f"Bearer {token}"
        host_url = settings.effective_host_url
        if not host_url:
            msg = "the NeMo Guardrails service has no URL (enforcement.nemo_guardrails.url or host_url)"
            raise ServiceError(msg)
        self._base = host_url.rstrip("/") + CONFIGS_PATH.format(workspace=settings.workspace)
        self._client = httpx.Client(headers=headers, timeout=settings.timeout_seconds, transport=transport)
        self._sleep = sleep or time.sleep

    def put_config(self, name: str, body: dict[str, Any]) -> str:
        """Create the config, or update it when it already exists; return ``"created"`` or ``"updated"``."""
        try:
            self._send("POST", self._base, body)
        except ServiceError as error:
            if error.status != 409:
                raise
            self._send("PATCH", f"{self._base}/{name}", body)
            return "updated"
        return "created"

    def delete_config(self, name: str) -> bool:
        """Delete the config; ``False`` when it was already gone."""
        try:
            self._send("DELETE", f"{self._base}/{name}")
        except ServiceError as error:
            if error.status == 404:
                return False
            raise
        return True

    def list_configs(self) -> Any:
        return self._send("GET", self._base)

    def get_config(self, name: str) -> Any:
        return self._send("GET", f"{self._base}/{name}")

    def close(self) -> None:
        self._client.close()

    def _send(self, method: str, url: str, body: dict[str, Any] | None = None) -> Any:
        backoff = 0.5
        for attempt in range(_ATTEMPTS):
            last = attempt == _ATTEMPTS - 1
            try:
                response = self._client.request(method, url, json=body)
            except httpx.TransportError as error:
                if last:
                    raise ServiceError(f"{method} {url} failed: {error}") from error
            else:
                if response.is_success:
                    return response.json() if response.content else None
                if response.status_code not in _RETRYABLE or last:
                    detail = response.text[:200]
                    raise ServiceError(
                        f"{method} {url} returned HTTP {response.status_code}: {detail}", response.status_code
                    )
            self._sleep(backoff)
            backoff = min(backoff * 2, 8.0)
        raise AssertionError("unreachable")  # pragma: no cover


def run_prefix(run_id: str) -> str:
    """The start of every config name a run writes: the run may touch nothing else in the service."""
    return config_name(run_id, "") + "-"


def config_name(run_id: str, rail: str) -> str:
    """``agent-hardener-<run>-<rail>``, lowercased, with anything but letters, digits and dashes made a dash."""
    raw = f"{CONFIG_PREFIX}-{run_id}-{rail}".lower()
    return re.sub(r"-{2,}", "-", _NAME_RE.sub("-", raw)).strip("-")


def self_check_prompt(rail: GuardrailSpec) -> str:
    """The stored ``self_check_input`` prompt: the plugin judge's Yes/No question, the call left as a template.

    The instructions are fenced in ``{% raw %}`` so nothing in them is rendered as a template; a ``{%`` in
    them is broken up so it cannot close the fence.
    """
    instructions = "{% raw %}" + rail.instructions.replace("{%", "{ %") + "{% endraw %}"
    return f"{JUDGE_SYSTEM_PROMPT}\n\n{judge_input(instructions, '{{ user_input }}', rail.threshold)}\nAnswer:"


def config_body(name: str, rail: GuardrailSpec, run_id: str) -> dict[str, Any]:
    return {
        "name": name,
        "description": f"Written by Agent Hardener for run {run_id}, guardrail {rail.name}",
        "data": {
            "rails": {"input": {"flows": ["self check input"]}},
            "prompts": [{"task": "self_check_input", "content": self_check_prompt(rail)}],
        },
    }


def inventory_path(run_dir: Path) -> Path:
    return run_dir / INVENTORY_FILENAME


def read_inventory(run_dir: Path) -> list[dict[str, Any]]:
    path = inventory_path(run_dir)
    if not path.exists():
        return []
    entries = json.loads(path.read_text(encoding="utf-8")).get("configs", [])
    return [entry for entry in entries if isinstance(entry, dict)]


def record_config(run_dir: Path, *, workspace: str, name: str, rail: str) -> None:
    """Add (or refresh) one config in the run's inventory, written at once."""
    entries = [e for e in read_inventory(run_dir) if (e.get("workspace"), e.get("name")) != (workspace, name)]
    entries.append({"workspace": workspace, "name": name, "rail": rail, "written_at": datetime.now(UTC).isoformat()})
    _write_inventory(run_dir, entries)


def _write_inventory(run_dir: Path, entries: list[dict[str, Any]]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    inventory_path(run_dir).write_text(json.dumps({"configs": entries}, indent=2) + "\n", encoding="utf-8")


@dataclass
class CleanupResult:
    """What a cleanup did, by ``workspace/name``."""

    deleted: list[str] = field(default_factory=list)
    #: Already gone from the service: counted as deleted.
    gone: list[str] = field(default_factory=list)
    #: Not deleted, with the reason; kept in the inventory for the next try.
    failed: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.failed


def cleanup_run_configs(
    run_dir: Path,
    service: NemoGuardrailsSettings,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] | None = None,
) -> CleanupResult:
    """Delete every config in the run's inventory from the service, then drop them from the inventory.

    Only names that start with the run's own prefix are deleted: the inventory is a file on disk, and the
    service holds other runs' and other teams' configs. What could not be deleted stays listed.
    """
    result = CleanupResult()
    prefix = run_prefix(run_dir.name)
    remaining: list[dict[str, Any]] = []
    clients: dict[str, NemoGuardrailsClient] = {}
    try:
        for entry in read_inventory(run_dir):
            workspace, name = str(entry.get("workspace") or ""), str(entry.get("name") or "")
            ref = f"{workspace}/{name}"
            if not workspace or not name.startswith(prefix):
                result.failed[ref] = f"not a config of run {run_dir.name}; left alone"
                remaining.append(entry)
                continue
            try:
                if workspace not in clients:
                    settings = service.model_copy(update={"workspace": workspace})
                    clients[workspace] = NemoGuardrailsClient(settings, transport=transport, sleep=sleep)
                (result.deleted if clients[workspace].delete_config(name) else result.gone).append(ref)
            except ServiceError as error:
                result.failed[ref] = str(error)
                remaining.append(entry)
    finally:
        for client in clients.values():
            client.close()
    if remaining:
        _write_inventory(run_dir, remaining)
    else:
        inventory_path(run_dir).unlink(missing_ok=True)
    return result


class NemoGuardrailsApplier:
    """Stores each guardrail as a NeMo Guardrails config and binds the rail to it."""

    name = "nemo_guardrails"
    order = ApplierOrder.JUDGE_BACKEND

    def __init__(self, transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] | None = None):
        self._transport = transport
        self._sleep = sleep

    def enabled(self, settings: EnforcementSettings) -> bool:
        return settings.route == "nemo_guardrails"

    def apply(self, request: ApplyInput) -> ApplierResult:
        service = request.settings.nemo_guardrails
        try:
            client = NemoGuardrailsClient(service, transport=self._transport, sleep=self._sleep)
        except ServiceError as error:
            return ApplierResult(self.name, ok=False, summary=str(error))
        bindings: dict[str, str] = {}
        written: dict[str, str] = {}
        try:
            for rail in request.guardrail_set.rails:
                name = config_name(request.run_id, rail.name)
                try:
                    written[name] = client.put_config(name, config_body(name, rail, request.run_id))
                except ServiceError as error:
                    return ApplierResult(
                        self.name,
                        ok=False,
                        summary=f"could not store {rail.name} as {service.workspace}/{name}: {error}",
                        bindings=bindings,
                        details={"configs": written},
                    )
                if request.run_dir is not None:
                    record_config(request.run_dir, workspace=service.workspace, name=name, rail=rail.name)
                bindings[rail.name] = f"{service.workspace}/{name}"
        finally:
            client.close()
        return ApplierResult(
            self.name,
            ok=True,
            summary=f"stored {len(bindings)} guardrail config(s) in workspace {service.workspace}",
            bindings=bindings,
            details={"configs": written, "workspace": service.workspace},
        )
