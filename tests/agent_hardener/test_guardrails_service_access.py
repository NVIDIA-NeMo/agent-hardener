# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The victim's sandbox can ask the NeMo Guardrails service for checks when the run uses it."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
import yaml

from agent_hardener.manifest import expand_manifest_data
from agent_hardener.models.session import ENFORCEMENT_ROUTE_ENV, NEMO_GUARDRAILS_ENV
from agent_hardener.openshell import policy_egress
from agent_hardener.openshell.lifecycle import sandbox_credentials
from agent_hardener.tools.openshell import openshell_config, prepare_relay_victim

if TYPE_CHECKING:
    from pathlib import Path

    from agent_hardener.openshell.lifecycle import OpenShellConfig

pytestmark = pytest.mark.unit

TOKEN_ENV = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"  # pragma: allowlist secret
CHECKS = "/apis/guardrails/v2/workspaces/team/checks"


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ENFORCEMENT_ROUTE_ENV, *NEMO_GUARDRAILS_ENV.values()):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(TOKEN_ENV, "service-token")
    monkeypatch.setenv("AGENT_HARDENER_SAFETY_API_KEY", "judge-key")
    monkeypatch.setattr(policy_egress, "host_gateway_allowed_ips", lambda: ["192.168.5.2/32"])
    monkeypatch.setattr(policy_egress, "resolve_private_ips", lambda host: ["10.96.0.7"] if "cluster" in host else [])


def _config(tmp_path: Path, url: str, route: str = "nemo_guardrails") -> OpenShellConfig:
    (tmp_path / "Dockerfile").write_text("FROM scratch\nWORKDIR /app\n", encoding="utf-8")
    (tmp_path / ".env").write_text("VICTIM_KEY=victim-key\n", encoding="utf-8")
    manifest = {
        "agent": {
            "name": "victim",
            "project_dir": ".",
            "dockerfile": "Dockerfile",
            "start_command": "serve",
            "binaries": ["/app/python"],
            "secrets": ["VICTIM_KEY"],
        },
        "enforcement": {
            "route": route,
            "nemo_guardrails": {"url": url, "model": "default/guard", "workspace": "team"},
        },
    }
    return openshell_config(expand_manifest_data(manifest, base_dir=tmp_path).victim_control)


def _service_block(config: OpenShellConfig) -> dict[str, Any] | None:
    policy = yaml.safe_load(prepare_relay_victim(config).policy_path.read_text(encoding="utf-8"))
    return policy["network_policies"].get(policy_egress.GUARDRAILS_SERVICE_KEY)


@pytest.mark.parametrize(
    ("url", "host", "port", "path", "allowed_ips"),
    [
        ("http://host.docker.internal:8080", "host.docker.internal", 8080, CHECKS, ["192.168.5.2/32"]),
        ("http://nemo.svc.cluster.local", "nemo.svc.cluster.local", 80, CHECKS, ["10.96.0.7"]),
        ("https://nemo.example.com/gateway/", "nemo.example.com", 443, f"/gateway{CHECKS}", None),
    ],
)
def test_the_victim_may_only_ask_the_service_for_checks(
    tmp_path: Path, url: str, host: str, port: int, path: str, allowed_ips: list[str] | None
) -> None:
    config = _config(tmp_path, url)

    block = _service_block(config)

    assert block is not None
    assert {"path": "/app/python"} in block["binaries"]
    [endpoint] = block["endpoints"]
    assert (endpoint["host"], endpoint["port"], endpoint.get("allowed_ips")) == (host, port, allowed_ips)
    assert endpoint["rules"] == [{"allow": {"method": "POST", "path": path}}]
    assert endpoint["enforcement"] == "enforce"
    assert "access" not in endpoint
    assert endpoint["credential_binding"] == {"provider": config.provider}


def test_the_sandbox_gets_the_service_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(tmp_path, "http://host.docker.internal:8080")
    without_token = {"VICTIM_KEY": "victim-key", "AGENT_HARDENER_SAFETY_API_KEY": "judge-key"}
    assert sandbox_credentials(config) == {**without_token, TOKEN_ENV: "service-token"}

    monkeypatch.delenv(TOKEN_ENV)  # a local service may have no authentication
    assert sandbox_credentials(config) == without_token


def test_the_direct_route_gets_neither(tmp_path: Path) -> None:
    config = _config(tmp_path, "http://host.docker.internal:8080", route="direct")
    assert _service_block(config) is None
    assert TOKEN_ENV not in sandbox_credentials(config)
