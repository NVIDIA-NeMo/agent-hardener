<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The NeMo Helix path

Through Helix, Agent Hardener is a plugin: `nemo agent-hardener …` commands, war-games as Helix jobs, results
in Studio, and keys in the Helix secrets store. This file takes the machine from Docker and OpenShell already
green to a green `nemo agent-hardener doctor`. Helix's own `nemo-agent-hardener` skill covers the war-game
after that. Its `references/setup.md` is the upstream version of this file, so if the two disagree on a Helix
detail, Helix's copy wins.

## 1. Install Helix from source

The PyPI package (`pip install nemo-helix`, `uv tool install nemo-helix`) has **no Agent Hardener plugin**. The
probe's `helix.install_kind` says which install is present:

| `install_kind` | Meaning | Next |
|---|---|---|
| `source` and `agent_hardener_plugin: true` | ready | step 2 |
| `pypi` | the plugin is missing (`No such command 'agent-hardener'`) | [needs OK] remove it, then install from source |
| null | not installed | install from source |

Remove a PyPI install:

```bash
nemo services stop 2>/dev/null; uv tool uninstall nemo-helix 2>/dev/null; pip uninstall -y nemo-helix 2>/dev/null
hash -r; which nemo           # prints nothing
```

Never `apt install nemo`: that package is an unrelated file manager.

Install. Flox provides the toolchain versions Helix needs:
- if `tools.flox` is false: `curl -fsSL https://get.flox.dev | sh` [auto], then open a new shell;
- uv must be 0.13.4 or newer, and `make bootstrap` fails on an older one: `uv self update` [auto]. If uv came
  from a package manager, upgrade it there instead.

```bash
git clone https://github.com/NVIDIA-NeMo/nemo-helix.git
cd nemo-helix
make bootstrap                # several minutes; ends with "bootstrap completed"
flox -q activate -- bash -c 'which nemo && nemo agent-hardener --help'
# → …/nemo-helix/.venv/bin/nemo, and a help listing setup, doctor, init, synth-benign, run, status
```

`flox -q activate` opens an interactive shell. From your tool, wrap every `nemo` command as
`flox -q activate -- bash -c '<command>'`, run from the `nemo-helix` directory. The user's own terminals need
`cd nemo-helix && flox -q activate` once each.

## 2. Start the services

They must keep running for the whole session, so start them where they survive: the user's own terminal (or
tmux), or in the background with a log:

```bash
cd nemo-helix && nohup flox -q activate -- bash -c \
  'NHX_STUDIO_PLATFORM_BASE_URL=http://localhost:8080 nemo services run --service-group all --controllers models,jobs --host 0.0.0.0 --port 8080' \
  > ~/nemo-helix-services.log 2>&1 &
```

Every flag matters, and leaving one out fails silently later:

| Flag | Without it |
|---|---|
| `--controllers models,jobs` | `jobs` missing: every war-game stays in `created` forever, with no error. `models` missing: provider models are never discovered |
| `--host 0.0.0.0` | the sandboxed agent cannot reach Helix |
| `NHX_STUDIO_PLATFORM_BASE_URL` | Studio shows 404 or a blank page, with `Invalid URL: STUDIO_UI_VITE_PLATFORM_BASE_URL/…` in the browser console |
| `--port 8080` | only change it if 8080 is taken (ports.md), and then set `NHX_BASE_URL` and the Studio URL to match |

Wait up to about 3 minutes, then check:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/health/ready     # 200
flox -q activate -- bash -c 'nemo services status'                               # Health: healthy
```

Not 200 after 3 minutes: read the last 50 lines of `~/nemo-helix-services.log`, and match them in
troubleshooting.md under "Helix".

Every terminal that runs `nemo` needs `export NHX_BASE_URL=http://localhost:8080`, unless a saved config context
already points there (`nemo config` shows it). Don't export it over a context that points at a remote Helix the
user meant to use.

## 3. Register a model provider in Helix

Helix's own features (Fabric agents, `nemo models`) use a Helix inference provider. `nemo setup --auto` reads
the key from the environment. Load it from the env file in the same command, so it is never echoed:

| Provider | Variables `nemo setup --auto` reads |
|---|---|
| NVIDIA Build | `NEMO_DEFAULT_INFERENCE_KEY`, `NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com` |
| NVIDIA Inference | `NEMO_DEFAULT_INFERENCE_KEY`, plus `--inference-base-url https://inference-api.nvidia.com/v1` |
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
  otherwise prompts. A prompt needs a terminal, so make sure the file holds the key first (SKILL.md step 3e);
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
--safety-model <id>   --safety-base-url <url>   --safety-key-secret provider-key   (+ --defender guardrails --defender openshell)
```

`--safety-model` only applies together with an explicit `--defender` selection. Without one, the run warns
`safety model … not applied: no defender selection` and keeps the default judge.

A key exported in the shell that *started the services* overrides `~/.agent-hardener/.env` for every job.
The run logs `the platform environment overrides <NAME>`. If that key is stale, restart the services from a
shell that doesn't export it.

## 6. Doctor

```bash
flox -q activate -- bash -c 'nemo agent-hardener doctor'     # each check ✓, then "All checks passed."
```

Every ✗ line names what failed. troubleshooting.md has each one under "Helix". Don't continue past a red doctor.
