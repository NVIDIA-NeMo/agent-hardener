<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The NeMo Helix path

Through Helix, Agent Hardener is a plugin: `nemo agent-hardener …` commands, war-games as Helix jobs, results
in Studio, and keys in the Helix secrets store. This file takes the machine from Docker and OpenShell already
green to a green `nemo agent-hardener doctor`. The `agent-hardener` skill covers the war-game after that
(its references/helix.md).

Helix `main` gets its toolchain (uv, node and the rest, pinned in its `mise.toml`) from
[mise](https://mise.jdx.dev). Older Helix versions used Flox: if the checked-out `Makefile` has no
`TOOLCHAIN ?= mise` line, say so and follow that version's own CONTRIBUTING instead.

Every `nemo` command in this file runs from the checkout (`cd ~/nemo-helix` first), as
`script/uv run --frozen nemo …` (see "Running `nemo`" in step 1).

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
- every `nemo` command still runs from the local checkout (`script/uv run --frozen nemo …`);
- in SKILL.md step 5, the Helix health row uses the remote URL, and the "how the services run" row is the remote team's
  business: say it is not checked from here. The probe's `health_ready_http` only tries localhost, so its `000`
  means nothing on this path.

Then do step 1 (the checkout and `make bootstrap`, but don't start services), and skip to step 4.

## 1. Install Helix from source

The PyPI package (`pip install nemo-helix`, `uv tool install nemo-helix`) has **no Agent Hardener plugin**. The
probe's `helix.install_kind` says which install is present, and `helix.checkouts` lists every bootstrapped
checkout it found (a folder named `nemo-helix…` in the home folder or one level below it, holding
`.venv/bin/nemo`), whether or not `nemo` is on `PATH`:

| `install_kind` | Meaning | Next |
|---|---|---|
| `source` and `agent_hardener_plugin: true` | ready | step 2 |
| `pypi` | the plugin is missing (`No such command 'agent-hardener'`) | [needs OK] remove it, then install from source |
| null, and `checkouts` empty | not installed | install from source |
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

Install. Helix needs mise 2026.11.15 or newer, GNU Make and a C compiler. mise installs the uv Helix pins, so the
host's uv version doesn't matter on this path:
- if `tools.mise` is false, or `mise --version` is older than 2026.11.15: macOS `brew install mise make bash`
  [auto] (macOS's own make and bash are too old for Helix's Makefile: run it as `gmake`); Linux
  `curl https://mise.run | sh` [auto] (no `sudo`; it installs to `~/.local/bin`). Don't ask: name it in the plan. Then `hash -r` and check
  `mise --version`. An old mise: `mise self-update`, or `brew upgrade mise`;
- a C compiler: macOS `xcode-select --install` [you]; Linux `build-essential` (Debian, Ubuntu) or `gcc` and
  `make` (Fedora), part of the user's `sudo` hand-over;
- without mise (`make TOOLCHAIN=system BOOTSTRAP_SHELL=0 bootstrap`), uv must be 0.13.4 or newer:
  `uv self update` [auto], or the package manager's upgrade if uv came from one. Use this only when
  the mise install fails or the user says they don't want mise.

**Never clone a second checkout by default.** If `helix.checkouts` lists one, use it: `helix.nemo_bin` is the
first one's `nemo`. If it lists several, ask which to use. A checkout in another place the probe doesn't search
(ask the user if they mention one) works the same. Only when there is none: clone it into the user's home (or
where they keep code), and remember the path: every later `nemo` command runs from there.

```bash
git clone https://github.com/NVIDIA-NeMo/nemo-helix.git ~/nemo-helix
cd ~/nemo-helix
git checkout <version>        # only when the user named one other than main ("Which Helix version" below)
mise trust                    # a fresh checkout's mise.toml is untrusted until this
make BOOTSTRAP_SHELL=0 bootstrap   # macOS: gmake. Several minutes; ends with "bootstrap completed"
script/uv run --frozen nemo agent-hardener --help
# → a help listing setup, doctor, init, synth-benign, run, status
```

`BOOTSTRAP_SHELL=0` stops bootstrap from opening an interactive development shell at the end, which would hang
your tool. "Install Mise, or use TOOLCHAIN=system" means mise is missing or not on `PATH`.

### Running `nemo`

From your tool, run every `nemo` command from the checkout as `script/uv run --frozen nemo …`. It uses the pinned
uv and the checkout's `.venv`, with no shell activation. When a command needs the key file loaded, wrap it so the
key is never echoed: `bash -c 'set -a; . ~/.agent-hardener/.env; set +a; script/uv run --frozen nemo …'`. Point it
at the local services with `NHX_BASE_URL=http://localhost:8080` in front, unless `nemo config` shows a saved
context the user means to use. For other pinned tools, `mise exec -- <tool>`.

The user's own terminals: `cd ~/nemo-helix`, then `eval "$(mise activate bash)"` (zsh: `mise activate zsh`;
fish: `mise activate fish | source`) once per terminal, unless their shell config already activates mise. After
that, plain `nemo` works there. The examples below write plain `nemo` inside `bash -c '…'` only where they need
the key file; read every `nemo` as `script/uv run --frozen nemo` from your tool.

### Which Helix version

Don't ask. A new checkout is `main`; an existing one stays on the version it has, unless its plugin is missing: then
propose switching it to `main` (below). When the user names another version themselves, turn it into something
`git checkout` takes, in the checkout:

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
- after any switch: `mise trust` and `make BOOTSTRAP_SHELL=0 bootstrap` again (it re-syncs the `.venv`), then
  `nemo agent-hardener setup` and `doctor`.

A pull request's plugin can need a newer Agent Hardener than PyPI has: `doctor` then reports a missing command
(troubleshooting.md, the `preflight` row), which the user fixes by installing Agent Hardener from its repository's
`main`, after an OK.

## 2. Start the services

First `bash <skill-dir>/scripts/check_ports.sh 8080`: it must be `free` (otherwise ports.md). They must keep
running for the whole session, so start them where they survive: the user's own terminal (or
tmux), or in the background with a log:

```bash
cd ~/nemo-helix && NHX_STUDIO_PLATFORM_BASE_URL=http://localhost:8080 nohup script/uv run --frozen \
  nemo services run --service-group all --controllers models,jobs --host 0.0.0.0 --port 8080 \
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
script/uv run --frozen nemo services status                                      # Health: healthy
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
| NVIDIA Inference (only when the user asked for it) | `NEMO_DEFAULT_INFERENCE_KEY`, plus `--inference-base-url https://inference-api.nvidia.com/v1` *instead of* `NEMO_DEFAULT_INFERENCE_BASE_URL` |
| OpenRouter | `OPENROUTER_API_KEY` |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Gemini | `GEMINI_API_KEY` |

Example for Build, with the key already in `~/.agent-hardener/.env` as `INFERENCE_API_KEY`:

```bash
bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  NEMO_DEFAULT_INFERENCE_KEY="$INFERENCE_API_KEY" NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com \
  script/uv run --frozen nemo setup --auto --no-start-services'
# → Registered provider '…', Default model: …, Setup complete!
script/uv run --frozen nemo inference providers list    # status READY
```

For NVIDIA Inference, the same wrapped command as above, with `NEMO_DEFAULT_INFERENCE_BASE_URL=…` removed and
`--inference-base-url https://inference-api.nvidia.com/v1` added.

For OpenRouter, OpenAI, Anthropic or Gemini, the same wrapped command with that provider's variable from the table
set from the file's key, and its base URL: for example Anthropic,
`ANTHROPIC_API_KEY="$INFERENCE_API_KEY" script/uv run --frozen nemo setup --auto --no-start-services --inference-base-url https://api.anthropic.com/v1`
inside the same `bash -c 'set -a; . ~/.agent-hardener/.env; set +a; …'` (a bare `$INFERENCE_API_KEY` in your own shell is empty). The
flag takes the `/v1` URL; only the Build variable takes Helix's form without it. OpenAI, Anthropic and
Gemini are unverified here: if `providers list` doesn't show READY, say so and stop at a card.

`nemo setup --auto` skips any model that fails right now (HTTP 503) and prints the default it picked. When you
call through Helix, keep the `default/` prefix on that model id.

## 4. Agent Hardener inside Helix

```bash
script/uv run --frozen nemo agent-hardener setup
# → "Inference credential provisioned from …" … "Setup complete."   (first run: several minutes)
```

This step:
- installs Agent Hardener and garak in their own environments;
- keeps an `INFERENCE_API_KEY` already in `~/.agent-hardener/.env`. Otherwise, and always with `--force`, it
  looks in this order: the Helix secret `agent-hardener-inference-key` (workspace `default`), then
  `INFERENCE_API_KEY` in the environment, then a prompt, and writes what it finds into the file. A prompt needs a
  terminal, so make sure the file holds the key first (SKILL.md step 4e);
- points the gateway at Docker, and registers `auto-defender`.

### Replacing the key

`setup --force` alone isn't enough when the Helix secret exists: the secret wins and overwrites the new key in the
file. In this order:

1. [you] The user writes the new key into `~/.agent-hardener/.env` (SKILL.md step 4e).
2. Check which Helix secrets hold a key: `script/uv run --frozen nemo secrets list`. Update each one that exists,
   `agent-hardener-inference-key` and the `provider-key` from step 5, from the file [needs OK]:

   ```bash
   bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
     printf "%s" "$INFERENCE_API_KEY" | script/uv run --frozen nemo secrets update agent-hardener-inference-key --from-file -'
   ```

3. `script/uv run --frozen nemo agent-hardener setup --force`, then `doctor`.
4. Check the new key works: `check_model.sh` (SKILL.md step 4e).

A sandbox created with the old key keeps it: troubleshooting.md, the 401 row in section 5.

## 5. Keys for Agent Hardener's model groups

On Build with the default models, step 4's key is all you need. For any other provider, store the key in the
Helix secrets store and point each model group at it. The flags work on `init` (stored on the manifest),
`manifest set` (change a stored one) and `run` (this run only). Pipe the value in from the file, so it never
shows up as an argument:

```bash
bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  printf "%s" "$INFERENCE_API_KEY" | script/uv run --frozen nemo secrets create provider-key --from-file - --description "Agent Hardener model key"'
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
   or a PR checked out with `gh`; a new `checkout` for another version), then `mise trust` and
   `make BOOTSTRAP_SHELL=0 bootstrap` again;
2. restart the services ([needs OK]: "Restart services that are already running");
3. `nemo agent-hardener setup`, then `doctor`. A doctor line about OpenShell being older than required means the
   plugin now pins a newer OpenShell: upgrade it (openshell.md) as its own [needs OK] step, then setup again.

## 6. Doctor

```bash
script/uv run --frozen nemo agent-hardener doctor     # each check ✓, then "All checks passed."
```

Every ✗ line names what failed. troubleshooting.md has each one under "3. NeMo Helix". Don't continue past a red doctor.
