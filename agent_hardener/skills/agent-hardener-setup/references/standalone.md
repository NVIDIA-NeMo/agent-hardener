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
  Your shell doesn't keep that export between commands: prefix each later `uv` or `agent-hardener` command with it,
  or call `~/.local/bin/agent-hardener` directly, until the agent session is restarted in a new terminal. uv's installer adds
  `~/.local/bin` to the shell profile, so the user's new terminals find it: say so in the hand-off.
- `--python 3.12` because the package supports 3.11–3.13. uv downloads 3.12 if the machine lacks it, so the
  system Python doesn't matter.
- Already installed: keep the CLI when its OpenShell pin (probe `agent_hardener.openshell_pin`) matches the installed
  OpenShell and nothing fails. Upgrade (`uv tool upgrade nvidia-agent-hardener`) when a command rejects an
  option or a manifest field: an old version is the usual cause. Ask first, as for any existing install.
- A user who prefers pip (Debian/Ubuntu need the `python3-venv` package first): `python3.12 -m venv ~/.agent-hardener/venv && ~/.agent-hardener/venv/bin/pip install
  nvidia-agent-hardener`. Then use `~/.agent-hardener/venv/bin/agent-hardener` everywhere.

Read the OpenShell version it needs. Prefer re-running the probe (field `agent_hardener.openshell_pin`): it also
refreshes everything else. The one-liner is for a quick look, or when the probe can't run:
`"$(uv tool dir)/nvidia-agent-hardener/bin/python" -c 'from agent_hardener.openshell.gateway import OPENSHELL_VERSION as v; print(v)'`. Then do
openshell.md's Install or Upgrade with that version. If this package is *older* than this skill, the package's
pin wins.

## Upgrading an existing install

First, `check_ports.sh 8000 17670` and `openshell sandbox list --gateway auto-defender`. A war-game in progress
(ports.md) holds a sandbox on the gateway: upgrading OpenShell, re-running `setup` or deleting sandboxes would kill
it. Ask the user to let it finish, or to stop it themselves, then continue.

In the same place it was installed:
- uv tool: `uv tool upgrade nvidia-agent-hardener`;
- a venv: `<venv>/bin/pip install -U nvidia-agent-hardener`. Don't add a second install with uv: two
  `agent-hardener` binaries on `PATH` then disagree.

Then:
1. Re-run the probe, and read the new `agent_hardener.openshell_pin`. If OpenShell is older, upgrade it
   (openshell.md) [needs OK], or a [you] hand-over when `tools.sudo` is `password`. Sandboxes left from runs on the old version are stale: delete them first.
2. `agent-hardener setup`.
3. `agent-hardener skills install --force` in each project that has the skills, so they match the new version.
   To find them: `find ~ -maxdepth 5 -type d \( -path '*/.claude/skills/agent-hardener' -o -path '*/.agents/skills/agent-hardener' \) 2>/dev/null`, or ask.
4. The step 5 checks in SKILL.md. Offer the example run only if the user wants proof the new version works.

## 2. `agent-hardener setup`

Once OpenShell is installed and Docker answers:

```bash
agent-hardener setup
```

Expected, in order:
- `garak ready: <path>`: the attacker's environment is built (first time: several minutes, about 2 GB);
- `OpenShell gateway 'auto-defender' ready.`

It only does what's missing, so it is safe to re-run. `--force` rebuilds the garak environment: use it after a
setup that was interrupted or failed halfway, because a half-built environment still counts as present. If the gateway
line is a warning instead, see openshell.md, "Connect the `auto-defender` gateway".

## 3. Where the key lives

Standalone commands read keys from the **process environment first**, then from `--env-file`. The default
`--env-file` is `.env` in the *current directory*, so a key in `~/.agent-hardener/.env` is only seen when you
say so. Pick one, and keep to it:

- **Recommended:** keep keys in `~/.agent-hardener/.env` (SKILL.md step 4e writes it there). Pass
  `--secrets-file ~/.agent-hardener/.env` to `init` (it sets the manifest's `agent.secrets_file`; `init` has no
  `--env-file`), and `--env-file ~/.agent-hardener/.env` to `synth-benign` and `run`.
- Or any single file the user prefers (a project's `.env`): the same two flags with its absolute path
  (`--secrets-file` at `init`, `--env-file` at `synth-benign` and `run`). One file per key, read by both. In a git project, check
  `git check-ignore <file>` prints it; if not, add it to `.gitignore` after the user's OK. Also check
  `git ls-files --error-unmatch <file>`: if that succeeds, the file is already committed, `.gitignore` won't help,
  and the key is in the history: the user rotates it (and removes the file from the index).

A shell `export` beats the file. If `awk 'BEGIN{for (k in ENVIRON) print k}' | grep -E '^(INFERENCE_API_KEY|NIM_API_KEY|AGENT_HARDENER_|GARAK_)'`
(names only: never print `env` lines whole, they carry the values)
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
bash <skill-dir>/scripts/check_model.sh --base-url <analysis base url> --model <analysis model> \
   --key-var INFERENCE_API_KEY --env-file ~/.agent-hardener/.env          # HTTP 200
bash <skill-dir>/scripts/check_ports.sh 8000                                # 8000 free
```

There is no `doctor` command in standalone. These three checks, plus a clean `agent-hardener setup`, are the
equivalent. `agent-hardener run` also runs its own preflight before building anything:
- the OpenShell CLI and version, the gateway, Docker, compose and garak;
- a one-token call to every model it will use;
- with `enforcement.route: nemo_guardrails`, a test guardrail in the NeMo Guardrails service (providers.md).

`agent-hardener preflight --config <manifest> --env-file <key file>` runs the same checks without starting a run.

A bad input therefore fails in seconds, with a cause and a fix.

## 5. Skills for later

`agent-hardener skills install` copies the `agent-hardener` skill (running and reading war-games) and this
setup skill into the current project's `.claude/skills/` (Claude Code). `--target agents` writes them to
`./.agents/skills/` for Codex and Cursor, and `-t claude -t agents` does both. After an upgrade,
`agent-hardener skills install --force` with the same targets refreshes them to match the new version.
