# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check everything an end-to-end probe comparison needs, before anything is cloned or run.

    python .agents/skills/add-attacker/preflight.py \
        --repo https://github.com/NVIDIA-NeMo/agent-hardener.git \
        --repo git@gitlab-master.nvidia.com:networking-ai/security/projects/agents-lab.git \
        --key INFERENCE_API_KEY=https://inference-api.nvidia.com/v1 \
        [--helix http://localhost:8080] [--no-docker] [--no-openshell]

Every check runs; each failure says what failed and how to fix it. Exits 1 when any check failed, so the
caller stops there.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable

Check = tuple[str, Callable[[], str | None]]


def _run(argv: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=10"}
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, check=False)  # noqa: S603 - fixed argv, no shell


def _repo(url: str) -> str | None:
    host = url.rsplit("@", maxsplit=1)[-1].split(":", maxsplit=1)[0] if url.startswith("git@") else url.split("/")[2]
    try:
        result = _run(["git", "ls-remote", "--exit-code", url, "HEAD"])
    except subprocess.TimeoutExpired:
        return f"no answer from {host} in 30s: check the network or VPN"
    if result.returncode == 0:
        return None
    error = (result.stderr.strip().splitlines() or ["no output"])[-1]
    if url.startswith("git@"):
        fix = f"add an SSH key to your {host} account and load it (ssh-add), or use the HTTPS URL with a token"
    elif "github.com" in host:
        fix = "run `gh auth login` and `gh auth setup-git`, or set a token git can use for github.com"
    else:
        fix = f"configure a credential for {host} (a personal access token in git's credential helper)"
    return f"cannot read {url}: {error}. Fix: {fix}"


def _key(spec: str) -> str | None:
    name, _, base_url = spec.partition("=")
    value = os.environ.get(name)
    if not value:
        return f"{name} is not set. Fix: export it, or put it in the .env the run reads"
    if not base_url:
        return None
    request = urllib.request.Request(base_url.rstrip("/") + "/models", headers={"Authorization": f"Bearer {value}"})  # noqa: S310 - a URL the caller passed
    try:
        with urllib.request.urlopen(request, timeout=30):  # noqa: S310 - a URL the caller passed
            return None
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            return (
                f"{name} is rejected by {base_url} (HTTP {error.code}). Fix: a valid, unexpired key for that endpoint"
            )
        return f"{base_url}/models answered HTTP {error.code} for {name}. Fix: check the endpoint URL"
    except (urllib.error.URLError, TimeoutError) as error:
        return f"cannot reach {base_url}: {error}. Fix: check the network or VPN"


def _tool(name: str, probe: list[str], fix: str) -> Callable[[], str | None]:
    def check() -> str | None:
        if shutil.which(name) is None:
            return f"{name} is not on PATH. Fix: {fix}"
        try:
            result = _run(probe)
        except subprocess.TimeoutExpired:
            return f"`{' '.join(probe)}` did not answer in 30s. Fix: {fix}"
        if result.returncode != 0:
            return f"`{' '.join(probe)}` failed: {(result.stderr or result.stdout).strip()[:200]}. Fix: {fix}"
        return None

    return check


def _helix(url: str) -> str | None:
    try:
        with urllib.request.urlopen(  # noqa: S310 - a URL the caller passed
            url.rstrip("/") + "/apis/agent-hardener/v2/workspaces/default/manifests", timeout=15
        ):
            return None
    except (urllib.error.URLError, TimeoutError) as error:
        return f"Helix does not answer at {url}: {error}. Fix: start it (nemo-helix SETUP.md) or pass its URL"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", action="append", default=[], help="A repo URL the run clones or fetches.")
    parser.add_argument("--key", action="append", default=[], help="NAME or NAME=base_url of a model endpoint.")
    parser.add_argument("--helix", help="URL of the Helix server, when Helix runs the war-games.")
    parser.add_argument("--no-docker", action="store_true", help="Skip the Docker check.")
    parser.add_argument("--no-openshell", action="store_true", help="Skip the OpenShell check.")
    args = parser.parse_args()
    assert args.repo or args.key, "pass at least one --repo or --key"

    checks: list[Check] = [(f"repo {url}", lambda url=url: _repo(url)) for url in args.repo]
    checks += [(f"key {spec.partition('=')[0]}", lambda spec=spec: _key(spec)) for spec in args.key]
    checks.append(("uv", _tool("uv", ["uv", "--version"], "install uv (https://docs.astral.sh/uv/)")))
    checks.append(
        ("just", _tool("just", ["just", "--version"], "install just (https://just.systems); setup runs through it"))
    )
    if not args.no_docker:
        checks.append(("docker", _tool("docker", ["docker", "info"], "install Docker and start its daemon")))
    if not args.no_openshell:
        checks.append(
            (
                "openshell",
                _tool("openshell", ["openshell", "--version"], "install the OpenShell CLI (run-and-debug, Step 0)"),
            )
        )
    if args.helix:
        checks.append((f"helix {args.helix}", lambda: _helix(args.helix)))

    failures = 0
    for label, check in checks:
        problem = check()
        failures += problem is not None
        print(f"{'FAIL' if problem else 'ok  '}  {label}" + (f"\n      {problem}" if problem else ""))
    if failures:
        print(
            f"\n{failures} of {len(checks)} checks failed. Nothing was cloned or run; fix the above and run this again."
        )
        sys.exit(1)
    print(f"\nAll {len(checks)} checks passed.")


if __name__ == "__main__":
    main()
