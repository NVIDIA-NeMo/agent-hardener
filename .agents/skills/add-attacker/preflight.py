# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check the access an end-to-end probe comparison needs, before anything is cloned or run.

    python .agents/skills/add-attacker/preflight.py \
        --repo https://github.com/NVIDIA/garak.git \
        --key INFERENCE_API_KEY=https://inference-api.nvidia.com/v1 \
        --model INFERENCE_API_KEY=aws/anthropic/bedrock-claude-opus-4-6 \
        [--helix http://localhost:8080]

A ``--model`` asks that model for a few tokens with its key (one is too few for a reasoning
model such as gpt-5.2, which then answers HTTP 400), which proves the key, the model name and the
key's access to that model together. A ``--key`` with no ``--model`` only asks ``/models``, which some
endpoints answer without checking the key. Standard library only: it runs before anything is set up.

Local tools (Docker, OpenShell, uv, just) are `just setup`'s checks, not these. Every check runs; each
failure says what failed and how to fix it. Exits 1 when any check failed, so the caller stops there.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable

Check = tuple[str, Callable[[], str | None]]


def _repo(url: str) -> str | None:
    host = url.rsplit("@", maxsplit=1)[-1].split(":", maxsplit=1)[0] if url.startswith("git@") else url.split("/")[2]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=10"}
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv, no shell
            ["git", "ls-remote", "--exit-code", url, "HEAD"],  # noqa: S607 - git from PATH, as the clone uses it
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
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


def _key(spec: str, model: str | None = None) -> str | None:
    name, _, base_url = spec.partition("=")
    value = os.environ.get(name)
    if not value:
        return f"{name} is not set. Fix: export it, or put it in the .env the run reads"
    if not base_url:
        return None
    headers = {"Authorization": f"Bearer {value}"}
    if model is None:
        request = urllib.request.Request(base_url.rstrip("/") + "/models", headers=headers)  # noqa: S310 - a URL the caller passed
    else:
        body = {"model": model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 16}
        request = urllib.request.Request(  # noqa: S310 - a URL the caller passed
            base_url.rstrip("/") + "/chat/completions",
            data=json.dumps(body).encode(),
            headers={**headers, "Content-Type": "application/json"},
        )
    target = f"{model} at {base_url}" if model else base_url
    try:
        with urllib.request.urlopen(request, timeout=60):  # noqa: S310 - a URL the caller passed
            return None
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            return (
                f"{name} is rejected by {target} (HTTP {error.code}). Fix: a valid, unexpired key for that "
                "endpoint, with access to that model"
            )
        return f"{target} answered HTTP {error.code} for {name}. Fix: check the endpoint URL and the model name"
    except (urllib.error.URLError, TimeoutError) as error:
        return f"cannot reach {base_url}: {error}. Fix: check the network or VPN"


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
    parser.add_argument("--model", action="append", default=[], help="NAME=model: a model NAME's --key must serve.")
    parser.add_argument("--helix", help="URL of the Helix server, when Helix runs the war-games.")
    args = parser.parse_args()
    assert args.repo or args.key, "pass at least one --repo or --key"
    keys = {spec.partition("=")[0]: spec for spec in args.key}
    models: dict[str, list[str]] = {}
    for spec in args.model:
        name, _, model = spec.partition("=")
        assert model, f"--model {spec!r}: expected NAME=model"
        assert keys.get(name, "").partition("=")[2], f"--model {spec!r}: pass --key {name}=<base_url> for it"
        models.setdefault(name, []).append(model)

    checks: list[Check] = [(f"repo {url}", lambda url=url: _repo(url)) for url in args.repo]
    for name, spec in keys.items():
        if name not in models:
            checks.append((f"key {name}", lambda spec=spec: _key(spec)))
        checks += [(f"key {name} -> {m}", lambda spec=spec, m=m: _key(spec, m)) for m in models.get(name, [])]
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
