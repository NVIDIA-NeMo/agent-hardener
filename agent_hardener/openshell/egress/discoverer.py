# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Aggregate egress sources and map discovered hosts to policy-ready endpoints.

Beyond mapping hostnames to valid OpenShell host patterns, this resolves each host: when it resolves
to a private/internal IP, that IP is added to the endpoint's ``allowed_ips`` so OpenShell's anti-SSRF
guard (which blocks internal addresses by default) permits the agent's own declared dependencies.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

from agent_hardener.openshell.egress.base import PolicyEndpoint
from agent_hardener.openshell.egress.host_gateway import HOST_GATEWAY_ALIAS

logger = logging.getLogger(__name__)

_RESOLVE_WORKERS = 32

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from agent_hardener.openshell.egress.base import DiscoveredEndpoint, EgressSource


def host_pattern(host: str) -> str:
    """Convert a hostname to a host pattern OpenShell accepts.

    OpenShell rejects a bare ``*`` and TLD wildcards (``*.com``). For 3+ labels we use a subdomain
    wildcard over the parent (``integrate.api.nvidia.com`` → ``*.api.nvidia.com``); for a 2-label
    registrable domain we keep it exact (``tavily.com``) so we never emit an illegal TLD wildcard.
    ``host.docker.internal`` also stays exact: ``normalize_host_gateway_allowed_ips`` matches it by
    exact host to add the bridge ``allowed_ips``, and without them OpenShell drops calls to the host.
    """
    if host == HOST_GATEWAY_ALIAS:
        return host
    labels = host.split(".")
    if len(labels) >= 3:
        return "*." + ".".join(labels[1:])
    return host


#: Ports OpenShell refuses on every endpoint (etcd, kube-apiserver, kubelet).
BLOCKED_PORTS = frozenset({2379, 2380, 6443, 10250, 10255})


def is_policy_host(host: str) -> bool:
    """True if ``host`` is a hostname OpenShell will take as an endpoint ``host``.

    Rejects empty hosts/labels and all-numeric names (``0.0.1``, octal ``0376.0251.0376``) — IP
    spellings that scanning attack payloads or test fixtures turns up, not real dependencies.
    """
    labels = host.split(".")
    if not host or any(not label for label in labels):
        return False
    return not all(label.isdigit() for label in labels)


def _never_authorized(ip: str) -> bool:
    """Loopback, link-local (incl. 169.254.169.254) and unspecified: never authorized by OpenShell."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return address.is_loopback or address.is_link_local or address.is_unspecified


def resolve_private_ips(host: str) -> list[str]:
    """Resolve ``host`` and return any private/internal IPs it maps to (empty on failure).

    These become SSRF-exemption ``allowed_ips`` — without them OpenShell blocks internal addresses.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    ips = {info[4][0] for info in infos}
    private: list[str] = []
    for ip in ips:
        try:
            if ipaddress.ip_address(ip).is_private:
                private.append(ip)
        except ValueError:
            continue
    return sorted(private)


class EgressDiscoverer:
    """Combine :class:`EgressSource` results into policy-ready, de-duplicated endpoints."""

    def __init__(
        self,
        sources: Iterable[EgressSource],
        resolver: Callable[[str], list[str]] = resolve_private_ips,
    ) -> None:
        self.sources = list(sources)
        self._resolver = resolver

    def endpoints(self) -> set[DiscoveredEndpoint]:
        """Union the raw (concrete host, port) endpoints surfaced by every source."""
        found: set[DiscoveredEndpoint] = set()
        for source in self.sources:
            found |= source.discover()
        return found

    def policy_endpoints(self) -> list[PolicyEndpoint]:
        """Map discovered hosts to sorted ``PolicyEndpoint``s (pattern, port, SSRF allowed_ips).

        Hosts that collapse to the same ``(pattern, port)`` are merged, unioning the private IPs
        each concrete host resolves to.
        """
        endpoints = [e for e in self.endpoints() if is_policy_host(e.host) and e.port not in BLOCKED_PORTS]
        hosts = sorted({endpoint.host for endpoint in endpoints})
        logger.info("egress discovery: resolving %d hosts", len(hosts))
        # Concurrent: a project can name hundreds of hosts, and an unresolvable one takes the resolver ~1s.
        with ThreadPoolExecutor(max_workers=_RESOLVE_WORKERS) as pool:
            resolved_by_host = dict(zip(hosts, pool.map(self._resolver, hosts), strict=True))
        allowed: dict[tuple[str, int], set[str]] = {}
        for endpoint in endpoints:
            resolved = resolved_by_host[endpoint.host]
            ips = {ip for ip in resolved if not _never_authorized(ip)}
            if resolved and not ips:
                # Resolves only to loopback/link-local/metadata addresses: an SSRF target picked up from
                # a payload or fixture, not a dependency — and OpenShell refuses to authorize it anyway.
                continue
            key = (host_pattern(endpoint.host), endpoint.port)
            allowed.setdefault(key, set()).update(ips)
        return [
            PolicyEndpoint(host=pattern, port=port, allowed_ips=tuple(sorted(ips)))
            for (pattern, port), ips in sorted(allowed.items())
        ]
