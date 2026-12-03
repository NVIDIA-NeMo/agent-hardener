<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The NeMo Helix path

Through Helix, Agent Hardener is a plugin: `nemo agent-hardener …` commands, war-games as Helix jobs, results
in Studio, and keys in the Helix secrets store. This file takes the machine from Docker and OpenShell already
green to a green `nemo agent-hardener doctor`. Helix's own `nemo-agent-hardener` skill covers the war-game
after that. Its `references/setup.md` is the upstream version of this file, so if the two disagree on a Helix
detail, Helix's copy wins.

Every `flox -q activate …` command in this file runs from the checkout (`cd ~/nemo-helix` first): Flox finds its
environment from the current directory.

Port 8080 below is the default. If Helix runs on another port (ports.md), use that port everywhere this file says
8080: `nemo services run --port`, `NHX_STUDIO_PLATFORM_BASE_URL`, `NHX_BASE_URL`, the `/health/ready` URL, the
process check and the Studio address.

## 0. A Helix that already runs elsewhere

If `nemo config` shows a saved context that points at a team's Helix (not `localhost`), the user may only need
the local half. In that case:
- don't start local services or export `NHX_BASE_URL=http://localhost:8080`; let the saved context decide;
- check the remote: `curl -s -o /dev/null -w '%{http_code}' <base-url>/health/ready` should print `200`;
- the source checkout is still needed for the `nemo agent-hardener` plugin (step 1);
- tell the user plainly: Docker, OpenShell, the `auto-defender` gateway and the agent under test (in its
  sandbox) all run on *this* machine, and only the platform is remote. Run
  `nemo agent-hardener setup` and `doctor` here;
- secrets and manifests live on the remote Helix, so ask the user which workspace to use;
- every `nemo` command still runs from the local checkout inside Flox (`flox -q activate -- bash -c '…'`);
- in SKILL.md step 5, the Helix health row uses the remote URL, and the "how the services run" row is the remote team's
  business: say it is not checked from here. The probe's `health_ready_http` only tries localhost, so its `000`
  means nothing on this path.

Then do step 1 (the checkout and `make bootstrap`, but don't start services), and skip to step 4.

## 1. Install Helix from source

The PyPI package (`pip install nemo-helix`, `uv tool install nemo-helix`) has **no Agent Hardener plugin**. The
probe's `helix.install_kind` says which install is present:

| `install_kind` | Meaning | Next |
|---|---|---|
| `source` and `agent_hardener_plugin: true` | ready | step 2 |
| `pypi` | the plugin is missing (`No such command 'agent-hardener'`) | [needs OK] remove it, then install from source |
| null | not installed | install from source |
| `other` | a `nemo` outside a venv (a system or pipx install) | `command -v nemo` and `nemo agent-hardener --help`: with the plugin, use it as is; without, treat it like `pypi` |

Remove a PyPI install, in this order, each step checked [needs OK]:

1. Stop its services first, while its `nemo` still exists: `nemo services stop`. If it answers
   `no services were started from this CLI` but 8080 is still held (`check_ports.sh 8080`), use
   `nemo services stop --force`. Don't uninstall while a hung Helix still holds 8080: nothing would be left to
   stop it cleanly.
2. Uninstall it: `uv tool uninstall nemo-helix` if it was installed with uv, `pip uninstall -y nemo-helix` if with
   pip. One of them reports what it removed.
3. `hash -r; which nemo` prints nothing.

Never `apt install nemo`: that package is an unrelated file manager.

Install. Flox provides the toolchain versions Helix needs (its own uv, so the host's uv version doesn't matter on this
path; an existing checkout whose `.venv` is out of date re-syncs itself on the first `flox -q activate`):
- if `tools.flox` is false: install it as https://flox.dev/docs/install-flox/install says for the platform:
  macOS `brew install flox` (Helix's own CONTRIBUTING names it); Linux Flox's `.deb` or `.rpm` (its apt/dnf
  repository at downloads.flox.dev). It needs `sudo`: [needs OK] with passwordless sudo, otherwise part of the
  user's `sudo` hand-over. Then `hash -r` and check `command -v flox`;
- outside Flox (`make TOOLCHAIN=system bootstrap`), uv must be 0.13.4 or newer: `uv self update` [auto]. Inside
  Flox, its own uv is used. If uv came
  from a package manager, upgrade it there instead.

Clone it into the user's home (or where they keep code), and remember the path: every later `nemo` command runs
from there. For an existing install, the probe's `helix.nemo_bin` (`<checkout>/.venv/bin/nemo`) gives the
checkout's location.

```bash
git clone https://github.com/NVIDIA-NeMo/nemo-helix.git ~/nemo-helix
cd ~/nemo-helix
git checkout <version>        # only when the user chose one other than main ("Which Helix version" below)
make bootstrap                # several minutes; ends with "bootstrap complete…", exit code 0
flox -q activate -- bash -c 'which nemo && nemo agent-hardener --help'
# → …/nemo-helix/.venv/bin/nemo, and a help listing setup, doctor, init, synth-benign, run, status
```

### Which Helix version

The interview asks for it (SKILL.md, step 2). Turn the answer into something `git checkout` takes, in the checkout:

| The user said | Command (from `~/nemo-helix`) |
|---|---|
| `main` (the default) | `git checkout main && git pull --ff-only` |
| a pull request, e.g. 4388 | `git fetch origin pull/4388/head:pr-4388 && git checkout pr-4388`. With `gh`: `gh pr checkout 4388`, which tracks the PR's branch so `git pull` later picks up its new commits |
| a branch | `git fetch origin <branch> && git checkout <branch>` (a branch on a fork: `gh pr checkout` on its PR, or add the fork as a remote) |
| a tag or a commit | `git fetch origin && git checkout <tag or sha>` (a detached checkout: say so; `git pull` won't move it) |

Then confirm and report it: `git -C ~/nemo-helix log --oneline -1` (and `git branch --show-current`). Put the
version and commit in the hand-off, since a pull request moves on.

**An existing checkout:**
- if `git -C <checkout> status --short` lists changes, they are the user's work: never switch over them. Ask:
  commit or stash them themselves, or use a second checkout (`git -C <checkout> worktree add ~/nemo-helix-<name>
  <version>`), which keeps the first one as it is;
- switching it is [needs OK]. If its services are running, stop them first (they run the old code;
  "Restart services that are already running");
- after any switch: `make bootstrap` again (the first `flox -q activate` also re-syncs a stale `.venv`), then
  `nemo agent-hardener setup` and `doctor`.

A pull request's plugin can need a newer Agent Hardener than PyPI has: `doctor` then reports a missing command
(troubleshooting.md, the `preflight` row), which the user fixes by installing Agent Hardener from its repository's
`main`, after an OK.

`flox -q activate` opens an interactive shell. From your tool, wrap every `nemo` command as
`flox -q activate -- bash -c 'export NHX_BASE_URL=http://localhost:8080; <command>'`, run from the `nemo-helix`
directory. Leave out the export only when `nemo config` shows a saved context the user means to use. The user's
own terminals need `cd ~/nemo-helix && flox -q activate` once each.

## 2. Start the services

First `bash <skill-dir>/scripts/check_ports.sh 8080`: it must be `free` (otherwise ports.md). They must keep
running for the whole session, so start them where they survive: the user's own terminal (or
tmux), or in the background with a log:

```bash
cd ~/nemo-helix && nohup flox -q activate -- bash -c \
  'NHX_STUDIO_PLATFORM_BASE_URL=http://localhost:8080 nemo services run --service-group all --controllers models,jobs --host 0.0.0.0 --port 8080' \
  > ~/nemo-helix-services.log 2>&1 &
```

Every flag matters, and leaving one out fails silently later:

| Flag | Without it |
|---|---|
| `--controllers models,jobs` | `jobs` missing: every war-game stays in `created` forever, with no error. `models` missing: provider models are never discovered |
| `--host 0.0.0.0` | the sandboxed agent cannot reach Helix (on a shared or cloud VM, keep 8080 firewalled from outside and reach Studio through the SSH tunnel: this API has no login) |
| `NHX_STUDIO_PLATFORM_BASE_URL` | Studio shows 404 or a blank page, with `Invalid URL: STUDIO_UI_VITE_PLATFORM_BASE_URL/…` in the browser console |
| `--port 8080` | only change it if 8080 is taken (ports.md), and then set `NHX_BASE_URL` and the Studio URL to match |

Wait up to about 3 minutes, then check:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/health/ready     # 200
flox -q activate -- bash -c 'nemo services status'                               # Health: healthy
```

Not 200 after 3 minutes: read the last 50 lines of `~/nemo-helix-services.log`, and match them in
troubleshooting.md, "3. NeMo Helix". On a fresh install, if the log points at the model provider, do step 3 now and
check again.

### Adding Helix to a machine that already runs Agent Hardener standalone

Reused as they are: OpenShell, the `auto-defender` gateway, Docker, and `~/.agent-hardener/.env` (Helix's setup keeps
the key it finds there). Helix's own setup installs Agent Hardener and garak again, in its own environments, so
plan the disk space. The standalone CLI is left alone and keeps working.

The `nohup` form doesn't survive a reboot. Say so in the hand-off, and give the command to start the services
again.

### Check how the services run

`doctor` and `/health/ready` both pass on a Helix started without the jobs controller or the Studio URL, and
every war-game then hangs in `created`. If you started the services yourself in this session with the full
command from step 2, that command is the evidence: skip this check. Otherwise check the running process itself:

```bash
P=$(lsof -t -iTCP:8080 -sTCP:LISTEN 2>/dev/null | head -n1)    # whoever owns the port, then up to the nemo process
while [ -n "$P" ] && [ "$P" != 1 ] && ! ps -o args= -p "$P" | grep -q 'bin/nemo services run'; do P=$(ps -o ppid= -p "$P" | tr -d ' '); done
ps -o args= -p "$P"                                  # must contain --controllers models,jobs and --host 0.0.0.0
```

Don't use `pgrep -f 'nemo services run'`: it matches your own shell (its command line contains the pattern) and
Helix services in other containers. The Studio URL lives in the process's environment, which you don't read
(it can hold keys): if you didn't start the services yourself, ask the user whether their start command set
`NHX_STUDIO_PLATFORM_BASE_URL`, or open Studio and look for the 404 / blank page.

### Restart services that are already running

[needs OK]: it interrupts runs in progress. Find out how they were started:
- **the `nohup` form above:** `nemo services stop`, then start them again with the full command;
- **in the user's own terminal or tmux pane:** ask the user to press Ctrl-C there [you], and check that 8080 is
  free (`check_ports.sh 8080`) before anything starts again. Then either they start the full command in the same
  place, or you start it with `nohup`. Tell them which, so two copies don't fight over 8080;
- **`nemo services stop` says `no services were started from this CLI`:** `nemo services stop --force`.

Then check the war-games that were stuck in `created` with `nemo agent-hardener status --limit 5`. If one is
still `created` a few minutes after the restart, start it again. Whether a queued job is picked up after a
restart hasn't been verified.

Every terminal that runs `nemo` needs `export NHX_BASE_URL=http://localhost:8080`, unless a saved config context
already points there (`nemo config` shows it). Don't export it over a context that points at a remote Helix the
user meant to use.

## 3. Register a model provider in Helix

Helix's own features (Fabric agents, `nemo models`) use a Helix inference provider. `nemo setup --auto` reads
the key from the environment. Load it from the env file in the same command, so it is never echoed:

| Provider | Variables `nemo setup --auto` reads |
|---|---|
| NVIDIA Build | `NEMO_DEFAULT_INFERENCE_KEY`, `NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com` (no `/v1`: that is Helix's form, as its own setup guide writes it; Agent Hardener's model groups take the `/v1` URL from providers.md) |
| NVIDIA Inference | `NEMO_DEFAULT_INFERENCE_KEY`, plus `--inference-base-url https://inference-api.nvidia.com/v1` *instead of* `NEMO_DEFAULT_INFERENCE_BASE_URL` |
| OpenRouter | `OPENROUTER_API_KEY` |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Gemini | `GEMINI_API_KEY` |

Example for Build, with the key already in `~/.agent-hardener/.env` as `INFERENCE_API_KEY`:

```bash
flox -q activate -- bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  NEMO_DEFAULT_INFERENCE_KEY="$INFERENCE_API_KEY" NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com \
  nemo setup --auto --no-start-services'
# → Registered provider '…', Default model: …, Setup complete!
flox -q activate -- bash -c 'nemo inference providers list'    # status READY
```

For NVIDIA Inference, the same wrapped command as above, with `NEMO_DEFAULT_INFERENCE_BASE_URL=…` removed and
`--inference-base-url https://inference-api.nvidia.com/v1` added (the flag takes the `/v1` URL; only the Build
variable takes Helix's form without it) (the key still comes from sourcing `~/.agent-hardener/.env` inside the Flox shell: a bare `$INFERENCE_API_KEY`
in your own shell is empty).

For OpenRouter, OpenAI, Anthropic or Gemini, the same wrapped command with that provider's variable from the table
set from the file's key, and its base URL: for example Anthropic,
`ANTHROPIC_API_KEY="$INFERENCE_API_KEY" nemo setup --auto --no-start-services --inference-base-url https://api.anthropic.com/v1`
inside the same `flox -q activate -- bash -c 'set -a; . ~/.agent-hardener/.env; set +a; …'`. OpenAI, Anthropic and
Gemini are unverified here: if `providers list` doesn't show READY, say so and stop at a card.

`nemo setup --auto` skips any model that fails right now (HTTP 503) and prints the default it picked. When you
call through Helix, keep the `default/` prefix on that model id.

## 4. Agent Hardener inside Helix

```bash
flox -q activate -- bash -c 'nemo agent-hardener setup'
# → "Inference credential provisioned from …" … "Setup complete."   (first run: several minutes)
```

This step:
- installs Agent Hardener and garak in their own environments;
- keeps an `INFERENCE_API_KEY` already in `~/.agent-hardener/.env`, otherwise takes it from the environment,
  otherwise prompts. A prompt needs a terminal, so make sure the file holds the key first (SKILL.md step 4e);
- points the gateway at Docker, and registers `auto-defender`.

`--force` replaces a saved key, after the user has written the new one into the file.

## 5. Keys for Agent Hardener's model groups

On Build with the default models, step 4's key is all you need. For any other provider, store the key in the
Helix secrets store and point each model group at it. The flags work on `init` (stored on the manifest),
`manifest set` (change a stored one) and `run` (this run only). Pipe the value in from the file, so it never
shows up as an argument:

```bash
flox -q activate -- bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  printf "%s" "$INFERENCE_API_KEY" | nemo secrets create provider-key --from-file - --description "Agent Hardener model key"'
```

Then, per group (the values come from providers.md):

```
--attack-model <id>   --attack-base-url <url>   --attack-key-secret provider-key
--analysis-model <id> --analysis-base-url <url> --analysis-key-secret provider-key
--safety-model <id>   --safety-base-url <url>   --safety-key-secret provider-key
```

`--safety-model` only applies together with an explicit defender selection, which `init` doesn't take: after
`init`, `nemo agent-hardener manifest set <name> --defender guardrails --defender openshell`, or `--defender` on
`run`. Without one, the run warns
`safety model … not applied: no defender selection` and keeps the default judge.

A key exported in the shell that *started the services* overrides `~/.agent-hardener/.env` for every job.
The run logs `the platform environment overrides <NAME>`. If that key is stale, restart the services from a
shell that doesn't export it.

## Upgrading Helix and its plugin

From the checkout, after the war-game check in SKILL.md ("Upgrading?"):
1. bring the checkout to the version the user wants now ("Which Helix version": `git pull --ff-only` on a branch
   or a PR checked out with `gh`; a new `checkout` for another version), then `make bootstrap` again;
2. restart the services ([needs OK]: "Restart services that are already running");
3. `nemo agent-hardener setup`, then `doctor`. A doctor line about OpenShell being older than required means the
   plugin now pins a newer OpenShell: upgrade it (openshell.md) as its own [needs OK] step, then setup again.

## 6. Doctor

```bash
flox -q activate -- bash -c 'nemo agent-hardener doctor'     # each check ✓, then "All checks passed."
```

Every ✗ line names what failed. troubleshooting.md has each one under "3. NeMo Helix". Don't continue past a red doctor.
