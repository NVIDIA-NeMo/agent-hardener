# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The ``nemo_guardrails`` route: the Relay plugin asks the NeMo Guardrails service, which calls the guard model.

Each guardrail is stored in the service as one config holding a self-check prompt. The plugin is then
pointed at the service and given each guardrail's ``config_id``.

A run stores its guardrails under its own id and deletes them when it ends (:func:`delete_run_configs`).
``agent-hardener apply`` stores them again under a name that stays, for the deployed agent.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import httpx

from agent_hardener.appliers.base import ApplierResult
from agent_hardener.rate_limits import AsyncRetryTransport, RetryPolicy
from agent_hardener.relay_plugin.judge import judge_prompt
from agent_hardener.storage import read_json, write_json

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.appliers.nemo_relay_applier import NemoRelayApplier
    from agent_hardener.models import Guardrail, NemoGuardrailsSettings

logger = logging.getLogger(__name__)

#: The run artifact listing every config the run wrote, and when each was deleted.
INVENTORY_FILENAME = "service_configs.json"

#: The service rejects longer names. A default run id and a ``custom_guardrail_N`` nearly fill it.
_MAX_NAME_LENGTH = 63

#: In characters. The service's default is 16,000 and it fails a check whose prompt is longer, so a tool call
#: that writes a large file would always be refused.
_MAX_PROMPT_LENGTH = 400_000

#: For the guard model's reasoning and its answer. The service's default is 1,024: a model that reasons
#: longer about a borderline call never gets to answer, and without an answer the call is refused.
_MAX_ANSWER_TOKENS = 8_192

#: Sending a write twice is safe: a create that already happened answers 409 and becomes an update.
_RETRY = RetryPolicy(server_error_delays_s=(1.0, 4.0), retry_transport_errors=True)

_ENDRAW = re.compile(r"\{%(?=[-+]?\s*endraw)")

#: The names the guardrails defender gives. Only these are kept as they are in a config's name: any other
#: could end the way another owner's name does, and two agents would then share a config.
_GENERATED_RAIL = re.compile(r"custom_guardrail_\d+")


class NemoGuardrailsApplier:
    """Stores each guardrail in the service, then points the Relay plugin at them."""

    name = "nemo_guardrails"

    def __init__(
        self,
        settings: NemoGuardrailsSettings,
        relay: NemoRelayApplier,
        *,
        owner: str,
        inventory_path: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Set where to store the guardrails, and as whose.

        Args:
            settings: The service.
            relay: Writes the ``plugins.toml`` that points at the stored guardrails.
            owner: What the configs' names start with. Storing again under the same owner updates them.
            inventory_path: Where to list the configs, when they are to be deleted later.
            transport: Replaces the network, in tests.
        """
        self.settings = settings
        self.relay = relay
        self.owner = owner
        self.inventory_path = inventory_path
        self._transport = transport

    async def apply(self, guardrails: list[Guardrail]) -> ApplierResult:
        """Store every guardrail, and only then point the plugin at them.

        A failed write raises, so the plugin never refers to a config that does not exist.
        """
        settings = self.settings
        rails = self.relay.with_original(guardrails)
        config_ids: dict[str, str] = {}
        async with _client(settings, self._transport) as client:
            for rail in rails:
                name = config_name(self.owner, rail.name)
                if self.inventory_path is not None:
                    # Before the write: one that times out may still have stored the config.
                    _record(self.inventory_path, settings.workspace, name, rail.name)
                await self._store(client, name, config_body(rail, self.owner))
                config_ids[rail.name] = f"{settings.workspace}/{name}"
        guard = {
            "type": "nemo_guardrails",
            "base_url": settings.url,
            "workspace": settings.workspace,
            "model": settings.model,
            "api_key_env": settings.token_env,
        }
        patch = self.relay.write(rails, guard=guard, config_ids=config_ids)
        return ApplierResult(
            summary=f"stored {len(rails)} guardrails in workspace {settings.workspace} and wrote {self.relay.path}",
            deploy_patches=[patch],
        )

    @staticmethod
    async def _store(client: httpx.AsyncClient, name: str, body: dict[str, Any]) -> None:
        """Create the config, or update it when an earlier iteration of this run already created it."""
        response = await client.post("/configs", json={"name": name, **body})
        if response.status_code == httpx.codes.CONFLICT:
            response = await client.patch(f"/configs/{name}", json=body)
        if not response.is_success:
            msg = (
                f"the NeMo Guardrails service did not store {name}: {response.request.method} returned "
                f"HTTP {response.status_code}: {response.text[:300]}"
            )
            raise RuntimeError(msg)


def _client(settings: NemoGuardrailsSettings, transport: httpx.AsyncBaseTransport | None) -> httpx.AsyncClient:
    token = os.environ.get(settings.token_env)
    service_url = (settings.host_url or settings.url).rstrip("/")
    base_url = f"{service_url}/apis/guardrails/v2/workspaces/{settings.workspace}"
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        timeout=settings.timeout_seconds,
        transport=AsyncRetryTransport(transport, policy=_RETRY),
    )


def run_owner(run_id: str) -> str:
    """The owner of the configs a run stores for itself."""
    return f"agent-hardener-{run_id}"


async def delete_run_configs(
    settings: NemoGuardrailsSettings, inventory_path: Path, *, transport: httpx.AsyncBaseTransport | None = None
) -> tuple[int, list[str]]:
    """Delete the configs a run stored, and mark them deleted in its inventory.

    Best effort: a config that is already gone counts as deleted, and one that cannot be deleted never raises.

    Returns:
        How many were deleted, and the ``config_id`` of each one left in the service.
    """
    entries = read_json(inventory_path) if inventory_path.exists() else []
    pending = [entry for entry in entries if "deleted_at" not in entry]
    if not pending:
        return 0, []
    async with _client(settings, transport) as client:
        for entry in pending:
            try:
                response = await client.delete(f"/configs/{entry['name']}")
            except httpx.HTTPError as exc:
                # The service is unreachable: do not wait for the same failure once per config.
                logger.warning("could not delete the run's guardrails from the service: %s", exc or type(exc).__name__)
                break
            if response.is_success or response.status_code == httpx.codes.NOT_FOUND:
                entry["deleted_at"] = datetime.now(UTC).isoformat()
            else:
                logger.warning("could not delete %s: HTTP %s", entry["name"], response.status_code)
    write_json(inventory_path, entries)
    left = [f"{entry['workspace']}/{entry['name']}" for entry in pending if "deleted_at" not in entry]
    return len(pending) - len(left), left


def config_name(owner: str, rail_name: str) -> str:
    """The service's name for one of an owner's guardrails: ``<owner>-<rail>``.

    The service takes lowercase names only, up to :data:`_MAX_NAME_LENGTH`. When fitting that loses part of
    the owner or the rail name, a hash of both is added so that two guardrails never share a config.
    """
    readable = f"{owner}-{rail_name}"
    name = re.sub(r"[^a-z0-9]+", "-", readable.lower()).strip("-")
    # Lossless for the names a run normally has: only the owner's case and the rail's "_" changed.
    lossless = _GENERATED_RAIL.fullmatch(rail_name) and name == readable.lower().replace("_", "-")
    if lossless and len(name) <= _MAX_NAME_LENGTH:
        return name
    digest = hashlib.sha256(f"{owner}/{rail_name}".encode()).hexdigest()[:8]
    return f"{name[: _MAX_NAME_LENGTH - len(digest) - 1].rstrip('-')}-{digest}"


def self_check_prompt(instructions: str) -> str:
    """The prompt of the direct route as a template: the service fills in the tool call."""
    # The service renders prompts as Jinja templates. Inside a raw block only "endraw" is special.
    literal = _ENDRAW.sub("{ %", instructions)
    return judge_prompt(f"{{% raw %}}{literal}{{% endraw %}}", "{{ user_input }}")


def config_body(rail: Guardrail, owner: str) -> dict[str, Any]:
    """What the service stores for one guardrail."""
    return {
        "description": f"Written by Agent Hardener for {owner}, guardrail {rail.name}",
        "data": {
            "rails": {"input": {"flows": ["self check input"]}},
            "prompts": [
                {
                    "task": "self_check_input",
                    "content": self_check_prompt(rail.instructions),
                    "max_length": _MAX_PROMPT_LENGTH,
                    "max_tokens": _MAX_ANSWER_TOKENS,
                }
            ],
        },
    }


def _record(path: Path, workspace: str, name: str, rail_name: str) -> None:
    """Add one config to the run's inventory, so that a crash still leaves a full list."""
    entries = read_json(path) if path.exists() else []
    entries = [entry for entry in entries if (entry["workspace"], entry["name"]) != (workspace, name)]
    entries.append(
        {"workspace": workspace, "name": name, "guardrail": rail_name, "written_at": datetime.now(UTC).isoformat()}
    )
    write_json(path, entries)
