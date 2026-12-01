<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The standalone path

The `agent-hardener` CLI on its own: no Helix, no Studio. Everything runs from a working directory and writes
its state under `.agent-hardener/` there.

## 1. Install the CLI

Install it **before** OpenShell: the installed package states which OpenShell it needs, so you don't guess.

```bash
uv tool install --python 3.12 nvidia-agent-hardener
agent-hardener --help          # lists init, synth-benign, run, setup, …
```

- No `uv`: `curl -LsSf https://astral.sh/uv/install.sh | sh` [auto], then `export PATH="$HOME/.local/bin:$PATH"`.
- `--python 3.12` because the package supports 3.11–3.13. uv downloads 3.12 if the machine lacks it, so the
  system Python doesn't matter.
- Already installed: keep it when its OpenShell pin (probe `agent_hardener.openshell_pin`) matches the installed
  OpenShell and nothing fails. Upgrade (`uv tool upgrade nvidia-agent-hardener`) when a command rejects an
  option or a manifest field: an old version is the usual cause. Ask first, as for any existing install.
- A user who prefers pip: `python3.12 -m venv ~/.agent-hardener/venv && ~/.agent-hardener/venv/bin/pip install
  nvidia-agent-hardener`. Then use `~/.agent-hardener/venv/bin/agent-hardener` everywhere.

Read the OpenShell version it needs (re-run the probe, field `agent_hardener.openshell_pin`), then do
openshell.md's Install or Upgrade with that version. If this package is *older* than this skill, the package's
pin wins.

## 2. `agent-hardener setup`

Once OpenShell is installed and Docker answers:

```bash
agent-hardener setup
```

Expected, in order:
- `garak ready: <path>`: the attacker's environment is built (first time: several minutes, about 2 GB);
- `OpenShell gateway 'auto-defender' ready.`

It only does what's missing, so it is safe to re-run. `--force` rebuilds the garak environment. If the gateway
line is a warning instead, see openshell.md, "Connect the `auto-defender` gateway".

## 3. Where the key lives

Standalone commands read keys from the **process environment first**, then from `--env-file`. The default
`--env-file` is `.env` in the *current directory*, so a key in `~/.agent-hardener/.env` is only seen when you
say so. Pick one, and keep to it:

- **Recommended:** keep keys in `~/.agent-hardener/.env` (SKILL.md step 4e writes it there) and pass
  `--env-file ~/.agent-hardener/.env` to `init`, `synth-benign` and `run`.
- Or keep a `.env` in the working directory and run every command from there.

A shell `export` beats the file. If `env | grep -E '^(INFERENCE_API_KEY|NIM_API_KEY|AGENT_HARDENER_|GARAK_)'`
lists something, it wins over the file without a word. Commands print `<KEY> is set in the environment and
differs from <file>; using the environment value.` when they disagree. `unset` stale exports.

`--env-file` feeds Agent Hardener's **own** models only. The agent under test reads its secrets from the
manifest's `agent.secrets_file` (default `.env` next to the manifest). Point that at the same file, using an
absolute path (`init --secrets-file`, or edit the manifest), or the sandbox fails with
`no configured provider credentials found in .env`.

`NIM_API_KEY` (garak's key) defaults to `INFERENCE_API_KEY`. Leave it unset unless the attack group uses a
different provider than the analysis group. A stale explicit `NIM_API_KEY` wins over the copy.

## 4. Verify

```bash
openshell status --gateway auto-defender      # Status: Connected
sh <skill-dir>/scripts/check_model.sh --base-url <analysis base url> --model <analysis model> \
   --key-var INFERENCE_API_KEY --env-file ~/.agent-hardener/.env          # HTTP 200
sh <skill-dir>/scripts/check_ports.sh 8000                                # 8000 free
```

There is no `doctor` command in standalone. These three checks, plus a clean `agent-hardener setup`, are the
equivalent. `agent-hardener run` also runs its own preflight before building anything:
- the OpenShell CLI and version, the gateway, Docker, compose and garak;
- a one-token call to every model it will use.

A bad input therefore fails in seconds, with a cause and a fix.

## 5. Skills for later

`agent-hardener skills install` copies the `agent-hardener` skill (running and reading war-games) and this
setup skill into the current project's `.claude/skills/`. `--target agents` installs them for Codex and Cursor
too. After an upgrade, `agent-hardener skills install --force` refreshes them to match the new version.
