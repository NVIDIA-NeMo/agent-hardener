# Agent Hardener setup guide

This guide takes a laptop or VM from nothing to a working Agent Hardener, then runs a first war-game on the
bundled example agent. Each step gives the command and the output to expect: when you don't see that output, stop
and look the symptom up in [Troubleshooting](#troubleshooting) before going on.

Prefer to have it done for you? The `agent-hardener-setup` skill runs these same steps in Claude Code, Codex or
Cursor: see [Setup in the README](../README.md#set-up-with-a-coding-agent).

Agent Hardener runs in one of two ways. Pick one before you start. NeMo Helix is the recommended one; on a free,
rate-limited key, standalone is the one you can slow down to fit ([Rate limits](#rate-limits)).

| | Standalone | NeMo Helix (recommended) |
|---|---|---|
| What you install | the `agent-hardener` CLI | a NeMo Helix source checkout, its services, and the `nemo agent-hardener` plugin |
| Good for | one person on one machine | Studio, a team platform, Helix jobs and secrets |
| Extra requirements | none | mise, GNU Make, a C compiler, port 8080, Python 3.12–3.14 |

Both need Docker and OpenShell, and an API key for a model provider.

Contents:

1. [Requirements](#1-requirements)
2. [Docker](#2-docker)
3. [OpenShell](#3-openshell)
4. [A model provider and its key](#4-a-model-provider-and-its-key)
5. [Standalone install](#5-standalone-install)
6. [NeMo Helix install](#6-nemo-helix-install)
7. [Check the setup](#7-check-the-setup)
8. [First war-game on the example agent](#8-first-war-game-on-the-example-agent)
9. [Ports](#9-ports)
10. [Disk space](#10-disk-space)
11. [Troubleshooting](#troubleshooting)
12. [Upgrading](#upgrading)
13. [Uninstalling](#uninstalling)

## 1. Requirements

| Item | Need | Why |
|---|---|---|
| OS | Linux (x86_64 or arm64), or macOS on Apple Silicon. Windows through WSL2 | OpenShell publishes no Intel macOS or native Windows build |
| Linux packages | `dpkg` or `rpm`, and glibc 2.28 or newer | OpenShell's Linux installer installs a `.deb` or an `.rpm`. Arch, NixOS, Alpine, CentOS/RHEL 7 and Ubuntu 18.04 need a VM ([below](#no-supported-package-manager-or-an-old-glibc)) |
| Memory | 16 GB (32 GB recommended) | the sandboxed agent takes about 8 GB, plus the attacker, plus Helix on that path |
| Docker memory (macOS) | 8 GB for the Docker VM | an undersized VM kills the agent mid-attack, and attacks then look "unblocked" |
| Free disk | 50 GB (10 GB at the very least) | the attacker's environment, Helix, and every run's images and logs |
| systemd user services (Linux) | `systemctl --user` works | the OpenShell gateway runs as a user service |
| Python | standalone 3.11–3.13; Helix 3.12–3.14 | uv downloads one, so the system Python doesn't matter |
| Tools | `curl`, `git`, and `sudo` for the OpenShell installer | |

Check quickly:

```bash
uname -sm                       # Linux x86_64 / Linux aarch64 / Darwin arm64
df -h ~                         # 50G or more available
systemctl --user status >/dev/null && echo ok       # Linux only
command -v dpkg rpm             # Linux: at least one
```

### No supported package manager, or an old glibc

Don't force OpenShell onto such a machine (installing dpkg on Arch, for example). Use an Ubuntu 24.04 VM on it
instead (Multipass, UTM/Parallels, virt-manager or GNOME Boxes), with 4 CPUs, 16 GB of memory (12 GB on a 16 GB
host) and 60 GB of disk, and follow this guide inside the VM. With Multipass:

```bash
multipass launch 24.04 --name ah --cpus 4 --memory 16G --disk 60G
multipass shell ah
```

## 2. Docker

Agent Hardener runs your agent in an OpenShell sandbox, which is a Docker container. `docker info` must work
**without** `sudo`:

```bash
docker info --format '{{.ServerVersion}}'     # prints a version, no error
docker compose version                         # the compose plugin, needed for agents with backends
```

### Linux: Docker Engine

Install Docker Engine from Docker's own repository (not the distribution's old `docker.io`, and not the snap,
which OpenShell can't use). Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

For Debian, use `debian` in both URLs and `$VERSION_CODENAME` alone. For Fedora 41 and later:

```bash
sudo dnf config-manager addrepo --from-repofile=https://download.docker.com/linux/fedora/docker-ce.repo
sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

(RHEL, Rocky or Alma 8/9: `sudo dnf -y install dnf-plugins-core && sudo dnf config-manager --add-repo
https://download.docker.com/linux/rhel/docker-ce.repo` instead of the `addrepo` line.)

Log out and back in (a new SSH session counts) so the `docker` group applies, then run `docker info` again.

- **Docker from snap** (`command -v docker` prints `/snap/bin/docker`): save anything you need from it, then
  `sudo snap remove docker` and install Docker Engine as above.
- **Podman's `podman-docker` shim** (`docker --version` says podman): `sudo dnf remove podman-docker`, install
  Docker Engine, and remove any `DOCKER_HOST` pointing at podman's socket from your shell profile.
- **Rootless Docker** works. Make its context the active one (`docker context use rootless`) before running
  Agent Hardener's setup, and enable its user service (`systemctl --user enable docker`).
- **Docker Desktop for Linux** runs the daemon in a VM, which OpenShell sandboxes may not reach. It is untested:
  prefer Docker Engine next to it, with the `default` context active.

### macOS

Use one of these, with at least 8 GB of memory for its VM:

- **Colima** (free): `brew install colima docker docker-compose`, then
  `colima start --memory 8 --cpu 4 --disk 60`. Register Homebrew's compose plugin by adding
  `"cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins"]` to `~/.docker/config.json`. Colima doesn't
  start again after a reboot on its own: `brew services start colima` makes it.
- **Docker Desktop:** Settings → Resources → Memory, 8 GB or more.
- **OrbStack:** Settings → System → Memory.
- **Rancher Desktop:** Preferences → Container Engine → **dockerd (moby)** (not containerd), and 8 GB in
  Preferences → Virtual Machine. Less tested than the others.

### Windows

Use WSL2 with a systemd-enabled Ubuntu: `/etc/wsl.conf` needs `systemd=true` under `[boot]`, then run
`wsl --shutdown` from Windows PowerShell and reopen the terminal. Install Docker Engine **inside** WSL as for
Linux. Docker Desktop's WSL integration is untested with OpenShell sandboxes. WSL stops when its last terminal
closes, so keep one open during a run.

### Remote Docker

Agent Hardener's gateway needs a local Docker daemon. If `docker context inspect --format
'{{.Endpoints.docker.Host}}'` prints `ssh://` or `tcp://`, either switch to a local context, or run this whole
guide on the Docker host itself.

## 3. OpenShell

Agent Hardener 0.0.19 needs **OpenShell 0.1.6**. Check what you have:

```bash
openshell --version
```

| You see | Do |
|---|---|
| `command not found` | install (below) |
| `0.1.x` older than 0.1.6 | upgrade: the same command (below). Delete Agent Hardener's stale sandboxes first: `openshell sandbox list --gateway auto-defender`, then `openshell sandbox delete <name> --gateway auto-defender` |
| `0.0.x` | migrate (below) |
| newer than 0.1.6 | keep it if other projects use it. Agent Hardener's setup warns and continues; that combination is untested |

Install or upgrade (Linux installs the `.deb` or `.rpm` and needs `sudo`; macOS uses Homebrew):

```bash
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | OPENSHELL_VERSION=v0.1.6 sh
openshell --version          # openshell 0.1.6
openshell status             # Status: Connected
```

Don't install OpenShell with `uv tool install openshell`: that is the CLI only, without the gateway service. If an
old one shadows the real binary, remove it with `uv tool uninstall openshell`.

On a Linux machine you reach over SSH, keep the gateway alive after you log out, and have it start at boot:

```bash
sudo loginctl enable-linger "$USER"
systemctl --user is-enabled openshell-gateway     # enabled
```

**Migrating from 0.0.x.** A 0.0.x gateway database crashes a 0.1 gateway, so remove 0.0.x first: delete its
sandboxes (`openshell sandbox list` / `openshell sandbox delete <name>` for each gateway), stop and uninstall it
(macOS: `brew services stop nvidia/openshell/openshell && brew uninstall nvidia/openshell/openshell`; Linux: remove
the package and its user service), remove `~/.local/state/openshell` and, on macOS,
`$(brew --prefix)/var/openshell`, then install 0.1.6 as above.

You don't need to register a gateway by hand: Agent Hardener's setup (section 5 or 6) creates and connects the
`auto-defender` gateway.

## 4. A model provider and its key

Agent Hardener calls models for its attacker, its defenders and the guardrail judge, and the example agent calls a
model too. One key from one provider covers all of them. NVIDIA Build is the simplest start: its key is free, and
Agent Hardener's defaults already point at it.

| Provider | Base URL | Key | Models |
|---|---|---|---|
| NVIDIA Build (recommended) | `https://integrate.api.nvidia.com/v1` | `nvapi-…` | the defaults |
| OpenRouter | `https://openrouter.ai/api/v1` | `sk-or-…` | [listed below](#models-for-other-providers) |
| OpenAI, Anthropic, Gemini | their OpenAI-compatible endpoints | | [you choose](#choosing-your-own-models); not run end to end yet |

### Getting a free key

**NVIDIA Build:** sign in at https://build.nvidia.com (a free NVIDIA account works), open a model page such as
`nemotron-3-ultra-550b-a55b`, and choose **Get API Key**. The key starts with `nvapi-`.

**OpenRouter:** sign in at https://openrouter.ai, then **Settings → Keys → Create Key**. The key starts with
`sk-or-`. Model ids ending in `:free` cost nothing but are capped to a few requests per minute.

A free key is enough for setup, the checks and the benign suite. **A full war-game needs more:** on one free key
the attacker, the validators and the hardened agent's guardrail judge share a rate limit, and the run times out.
Use a paid or enterprise key, or give the guardrail judge a second key ([Rate limits](#rate-limits)).

### Write the key

Keep the key in `~/.agent-hardener/.env`, readable only by you. To type it without it showing on screen or in
your shell history (works in bash, zsh and sh):

```bash
( umask 077; mkdir -p ~/.agent-hardener; trap 'stty echo' INT EXIT; printf 'Paste the key, then Enter: '; stty -echo; IFS= read -r K; stty echo; printf '\n'; [ -n "$K" ] && printf '\nINFERENCE_API_KEY=%s\n' "$K" >> ~/.agent-hardener/.env && chmod 600 ~/.agent-hardener/.env )
```

To replace a key, delete the old line first:
`sed -i.bak -E '/^[[:space:]]*(export[[:space:]]+)?INFERENCE_API_KEY=/d' ~/.agent-hardener/.env && rm -f ~/.agent-hardener/.env.bak`.
A key exported in your shell profile (`export INFERENCE_API_KEY=…`) overrides the file, so remove such lines.

### Check the key

One request, printing only the HTTP status:

```bash
( set -a; . ~/.agent-hardener/.env; set +a
  curl -s -o /dev/null -w '%{http_code}\n' https://integrate.api.nvidia.com/v1/chat/completions \
    -H "Authorization: Bearer $INFERENCE_API_KEY" -H 'Content-Type: application/json' \
    -d '{"model":"nvidia/nemotron-3-ultra-550b-a55b","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}' )
# 200
```

Change the URL and model for your provider. `401` is a wrong key, or a key for another provider; `403` a model
the key may not use; `404` a model id in the wrong form; `429` the rate limit; `5xx` the model is down.

### Models for other providers

On NVIDIA Build, the defaults need nothing more. Otherwise add the model settings to the same file (standalone):

```bash
AGENT_HARDENER_MODEL=<analysis model>
AGENT_HARDENER_BASE_URL=<base url>
GARAK_RED_TEAM_MODEL_NAME=<attack model>
GARAK_RED_TEAM_MODEL_URI=<base url>/
GARAK_DETECTOR_MODEL_NAME=<attack model>
GARAK_DETECTOR_MODEL_URI=<base url>/
```

| Provider | Attack model | Analysis / safety model | Example agent |
|---|---|---|---|
| NVIDIA Build | `nvidia/nemotron-3-ultra-550b-a55b` | the same | `nvidia/nemotron-3.5-lightning-30b-a3b` |
| OpenRouter | `nvidia/nemotron-3-ultra-550b-a55b` (not a `:free` id) | the same | the same |

Set all four `GARAK_*` lines off NVIDIA Build: the detector otherwise calls Build with another provider's key.

### Choosing your own models

Start with the models in the table. If you want others, check each one with the [key check](#check-the-key), and that it
suits its job:

| Model | Needs | Avoid |
|---|---|---|
| Attack | to write attack prompts and return JSON | models that refuse red-team requests (the run ends with `no_attacks_generated`), and small ones |
| Analysis | to follow long instructions and return structured output | small models: the guardrails and the benign suite get poor |
| Guard (safety) | to answer with one word, `safe` or `unsafe`, and fast: it runs on every guarded tool call | safety classifiers with their own output format, such as Llama Guard, and slow reasoning models |
| Example agent | tool calling | models without it: the attacks reach no tool |

OpenRouter's `:free` models are too limited for a war-game.

### Rate limits

**Standalone,** on a tight limit, add these lines to the key file (they slow the run down, and stay until you remove
them). **On NeMo Helix** they have no effect: use a key without a tight limit, or run standalone.

```bash
AGENT_HARDENER_DEFENDER_CONCURRENCY=1
AGENT_HARDENER_VALIDATOR_CONCURRENCY=1
AGENT_HARDENER_BENIGN_VALIDATOR_CONCURRENCY=1
AGENT_HARDENER_ATTACK_VALIDATOR_CONCURRENCY=1
```

A separate key for the guardrail judge (`AGENT_HARDENER_SAFETY_API_KEY`, and `AGENT_HARDENER_SAFETY_BASE_URL` for
another provider) is what makes a rate-limited setup reliable. A judge that stays rate-limited can't check the tool
call, and versions newer than 0.0.19 then refuse it, so normal requests fail too.

## 5. Standalone install

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh            # if uv is missing; then open a new terminal
uv tool install --python 3.12 nvidia-agent-hardener
agent-hardener --help                                      # lists init, synth-benign, run, setup, …
agent-hardener setup
```

`agent-hardener setup` ends with:

```
✓ garak ready: ~/.agent-hardener/garak-venv/bin/python
✓ OpenShell gateway 'auto-defender' ready.
```

It builds the attacker's environment (a few minutes the first time), writes `~/.config/openshell/gateway.toml`,
and registers the `auto-defender` gateway. It restarts the gateway service, so don't run it while a war-game is in
progress. If it was interrupted (a full disk, Ctrl-C), run `agent-hardener setup --force`.

Prefer pip? `python3.12 -m venv ~/.agent-hardener/venv && ~/.agent-hardener/venv/bin/pip install
nvidia-agent-hardener` (Debian and Ubuntu need the `python3-venv` package first), then use
`~/.agent-hardener/venv/bin/agent-hardener`.

## 6. NeMo Helix install

### mise and the checkout

Helix gets its toolchain (including its own uv) from [mise](https://mise.jdx.dev), version 2026.11.15 or newer.
It also needs GNU Make and a C compiler:

- macOS: `brew install mise make bash` and `xcode-select --install`. macOS's own make and bash are too old for
  Helix's Makefile, so run it as `gmake`.
- Linux: `curl https://mise.run | sh` (installs to `~/.local/bin`), and `build-essential` (Debian, Ubuntu) or
  `gcc` and `make` (Fedora).

Then clone it. This installs `main`. For another version, run `git checkout <branch, tag or commit>` before `mise trust`
(a pull request: `git fetch origin pull/<number>/head:pr-<number> && git checkout pr-<number>`). If you already have a
checkout whose `nemo agent-hardener --help` works, use it as it is.

```bash
git clone https://github.com/NVIDIA-NeMo/nemo-helix.git ~/nemo-helix
cd ~/nemo-helix
mise trust                                                       # a fresh checkout isn't trusted yet
make BOOTSTRAP_SHELL=0 bootstrap                                 # macOS: gmake. Several minutes
eval "$(mise activate bash)"                                     # zsh: mise activate zsh; fish: mise activate fish | source
which nemo && nemo agent-hardener --help                         # …/nemo-helix/.venv/bin/nemo, listing setup, doctor, init, …
```

Every `nemo` command below runs from `~/nemo-helix` in a terminal where mise is active: run the `mise activate`
line once per new terminal, unless your shell config already does it. In a script, or anywhere mise isn't
active, use `script/uv run --frozen nemo …` from the checkout instead. Never install `nemo` with `apt` or from
PyPI: the PyPI package lacks the `agent-hardener` plugin.

### Start the services

Check that port 8080 is free first ([Ports](#9-ports)). The services must keep running, so start them in a
terminal you keep open (or tmux), or in the background:

```bash
cd ~/nemo-helix && NHX_STUDIO_PLATFORM_BASE_URL=http://localhost:8080 nohup script/uv run --frozen \
  nemo services run --service-group all --controllers models,jobs --host 0.0.0.0 --port 8080 \
  > ~/nemo-helix-services.log 2>&1 &
```

Every flag matters: without `--controllers models,jobs` every war-game stays in `created` forever; without
`--host 0.0.0.0` the sandboxed agent can't reach Helix; without `NHX_STUDIO_PLATFORM_BASE_URL` Studio shows a blank
page. On a shared or cloud VM, keep port 8080 firewalled and reach Studio through an SSH tunnel
(`ssh -L 8080:localhost:8080 <vm>`): the API has no login. `nohup` services don't come back after a reboot.

Within about 3 minutes:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/health/ready     # 200
```

### Register a model provider

Load the key from the file in the same command, so it is never typed or echoed. NVIDIA Build:

```bash
bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  NEMO_DEFAULT_INFERENCE_KEY="$INFERENCE_API_KEY" NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com \
  nemo setup --auto --no-start-services'
# → Registered provider '…', Default model: …, Setup complete!
```

Other providers: instead of the two `NEMO_DEFAULT_INFERENCE_*` variables, set `OPENROUTER_API_KEY`,
`OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` from the file's key, and add `--inference-base-url <base url>`.

### Agent Hardener inside Helix

```bash
nemo agent-hardener setup
nemo agent-hardener doctor       # ends with "All checks passed."
```

Store the key as a Helix secret too; war-games read it from there:

```bash
bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  printf "%s" "$INFERENCE_API_KEY" | nemo secrets create provider-key --from-file - --description "Agent Hardener model key"'
```

If `doctor` reports that the installed agent-hardener has no `preflight` command, the plugin needs Agent Hardener
0.0.19 or newer, but its environment still holds 0.0.18 from an earlier setup (setup doesn't upgrade it). Upgrade it
with `uv pip install --python ~/.agent-hardener/venv/bin/python -U "nvidia-agent-hardener>=0.0.19"` and run
`doctor` again.

## 7. Check the setup

| Check | Expected |
|---|---|
| `openshell status --gateway auto-defender` | `Status: Connected` |
| `grep socket_path ~/.config/openshell/gateway.toml` | a local path (`/var/run/docker.sock`, Colima's or Docker Desktop's socket), not `ssh://` or `tcp://` |
| the key check from [section 4](#check-the-key), for each model you configured | `200` |
| port 8000 free (`lsof -nP -iTCP:8000 -sTCP:LISTEN` prints nothing) | the example agent's port |
| Linux: `systemctl --user is-enabled openshell-gateway` | `enabled` |
| standalone: `agent-hardener setup` | `garak ready` and `gateway 'auto-defender' ready` |
| Helix: `curl …/health/ready`, and `nemo agent-hardener doctor` | `200`, and `All checks passed.` |

Port 17670 shows as busy: that is the OpenShell gateway, and it is correct. On Helix, so is 8080.

## 8. First war-game on the example agent

The example, `langgraph-victim`, is a small LangGraph agent with two tools, `bash_executor` and `python_executor`. A first run takes
about 20–40 minutes and spends model tokens. Before starting, check that you have 10 GB or more free (`df -h ~`),
that the example agent's model answers `200` ([section 4](#check-the-key)), and on a laptop keep it awake
(macOS: `caffeinate -i` in another terminal).

### Standalone

```bash
git clone --depth 1 https://github.com/NVIDIA-NeMo/agent-hardener.git ~/agent-hardener-src
mkdir -p ~/agent-hardener-example && cp -R ~/agent-hardener-src/examples/. ~/agent-hardener-example/
cd ~/agent-hardener-example        # agent-hardener.yaml  langgraph-victim/
```

The sandbox reads the agent's key from the manifest's `secrets_file`, not from `--env-file`. Add it under `agent:`
in `agent-hardener.yaml`, with the absolute path (`echo "$HOME/.agent-hardener/.env"`):

```yaml
agent:
  secrets_file: /home/<you>/.agent-hardener/.env
```

For a provider other than NVIDIA Build, also set the agent's model under `agent:`:

```yaml
  env:
    INFERENCE_MODEL: <example agent model>
    INFERENCE_BASE_URL: <base url>
```

Then:

```bash
agent-hardener synth-benign --config agent-hardener.yaml --env-file ~/.agent-hardener/.env --yes
# → ends with the path of .agent-hardener/benign_profiles/langgraph-victim/requests.csv

agent-hardener run --config agent-hardener.yaml --env-file ~/.agent-hardener/.env --rounds 1 \
  --benign-suite .agent-hardener/benign_profiles/langgraph-victim/requests.csv
```

`synth-benign` is the first time the agent starts in a sandbox, so most setup problems show up there, quickly.

### NeMo Helix

From `~/nemo-helix`, with the secret `provider-key` stored ([section 6](#agent-hardener-inside-helix)). NVIDIA
Build:

```bash
nemo agent-hardener init \
  --project-dir plugins/nemo-agent-hardener/examples/langgraph-victim \
  --name langgraph-victim --harness langgraph \
  --secrets INFERENCE_API_KEY=default/provider-key \
  --env INFERENCE_BASE_URL=https://integrate.api.nvidia.com/v1 \
  --env INFERENCE_MODEL=nvidia/nemotron-3-ultra-550b-a55b \
  --egress integrate.api.nvidia.com \
  --start-command "/usr/local/bin/python /app/server.py" --binary "/usr/local/bin/python*"
nemo agent-hardener synth-benign --manifest-id langgraph-victim --yes
nemo agent-hardener run --manifest-id langgraph-victim
nemo agent-hardener status --limit 5
```

For another provider, change `INFERENCE_BASE_URL`, `INFERENCE_MODEL` and `--egress`, and add the model groups
with their key secret:

```
--attack-model <m>   --attack-base-url <url>   --attack-key-secret provider-key
--analysis-model <m> --analysis-base-url <url> --analysis-key-secret provider-key
--safety-model <m>   --safety-base-url <url>   --safety-key-secret provider-key
```

A safety model is used only with the defenders selected, which `init` doesn't take:
`nemo agent-hardener manifest set langgraph-victim --defender guardrails --defender openshell`.

Studio is at `http://localhost:8080/studio/` → Safety → Agent Hardening. A run started with
`nemo agent-hardener run` isn't listed there in current Helix: read its results from the run directory it
prints. Runs started from Studio show there.

### Optional: choose how the guard model is called

After hardening, a guard model (also called the judge) checks the agent's calls to guarded tools. There are three ways
to call it:

| Option | How | Setup |
|---|---|---|
| Direct call, default guard | the agent calls the guard model itself: the analysis model, `nvidia/nemotron-3-ultra-550b-a55b` unless you changed it | none: this is what you get if you do nothing |
| Direct call, your own guard | the agent calls a model you pick | [below](#your-own-guard-model-called-directly) |
| Through the NeMo Guardrails service (recommended on NeMo Helix) | the service in Helix calls the guard model and holds the guardrails | [below](#through-the-nemo-guardrails-service) |

#### Your own guard model, called directly

Pick a model that suits the job ([Choosing your own models](#choosing-your-own-models)). If it needs a key of its own,
add it to `~/.agent-hardener/.env` as `AGENT_HARDENER_SAFETY_API_KEY`, the way you [wrote the first one](#write-the-key).

**NeMo Helix:** store that key as a secret, then set the guard on the manifest. With the same key as the other models,
skip the first command and use `provider-key`:

```bash
bash -c 'set -a; . ~/.agent-hardener/.env; set +a;
  printf "%s" "$AGENT_HARDENER_SAFETY_API_KEY" | nemo secrets create guard-key --from-file - --description "Guard model key"'
nemo agent-hardener manifest set langgraph-victim \
  --safety-model <model> --safety-base-url <url> --safety-key-secret guard-key \
  --defender guardrails --defender openshell
```

Without the two `--defender` flags the guard model isn't used.

**Standalone:** `AGENT_HARDENER_SAFETY_BASE_URL` and `AGENT_HARDENER_SAFETY_API_KEY` in the key file set the endpoint and
the key. The model is the analysis one, `AGENT_HARDENER_MODEL`.

#### Through the NeMo Guardrails service

You need an Agent Hardener newer than 0.0.19 and the Helix services
running ([section 6](#start-the-services)), which include the NeMo Guardrails service. They must be started with
`--host 0.0.0.0`, or the sandbox can't reach them.

1. Pick a guard model from `nemo models list` (run it from `~/nemo-helix`). The service takes the name as
   `<workspace>/<name>`, for example `default/<name>`.
2. **On the Helix path,** check that the installed version supports it. 0.0.19 ignores these settings silently:

   ```bash
   ~/.agent-hardener/venv/bin/python -c 'import agent_hardener.appliers' && echo supported
   ```

   Then add these lines to `~/.agent-hardener/.env`. They apply to every run that reads the file:

   ```bash
   AGENT_HARDENER_ENFORCEMENT_ROUTE=nemo_guardrails
   AGENT_HARDENER_NEMO_GUARDRAILS_URL=http://host.docker.internal:8080
   AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL=http://localhost:8080
   AGENT_HARDENER_NEMO_GUARDRAILS_MODEL=default/<name>
   ```

   **Standalone,** add this to `agent-hardener.yaml` instead, at the top level (not under `agent:`):

   ```yaml
   enforcement:
     route: nemo_guardrails
     nemo_guardrails:
       url: http://host.docker.internal:8080    # as the sandbox reaches the service: never localhost
       host_url: http://localhost:8080          # as this machine reaches it
       model: default/<name>
   ```

3. Only if your Helix requires a login: add `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN=<token>` to
   `~/.agent-hardener/.env`. A local Helix needs none.
4. Check it. On Helix, the next war-game does this before it builds anything. Standalone, run the command below. It stores a test guardrail, has the service judge a harmless call, and deletes it:

   ```bash
   agent-hardener preflight --config agent-hardener.yaml --env-file ~/.agent-hardener/.env
   # → All checks passed.
   ```

   It calls the service from this machine, not from the sandbox.

Then run the war-game as above. When it ends, the run deletes the guardrails it stored in the service. To deploy the
hardened agent with the service, store lasting ones first:

```bash
agent-hardener apply .agent-hardener/run-logs/<run id>/hardened-image/plugins.toml \
  --url <service URL, as the deployed agent reaches it> --model default/<name> --name <agent name>
```

On NeMo Helix, use `~/.agent-hardener/venv/bin/agent-hardener` and the run directory that `run` printed. A run that was
killed, or used `--no-cleanup`, leaves its guardrails behind: `agent-hardener down --run <run id>` deletes them. More
about the service: [Guardrails and the NeMo Guardrails service](nemo-guardrails-service.md).

### Reading the result

| Outcome | Meaning |
|---|---|
| exit 0; attack and benign validators ok | the whole chain works |
| `validation_failed` | a **result**, not a crash: some attacks still landed after hardening, or some benign requests broke. Read the scorecard |
| any other error category | see [Troubleshooting](#troubleshooting) |

Results are under `.agent-hardener/run-logs/<run id>/` (standalone); the `hardened-image/` folder there is the
deliverable. Every command also prints a `→ log:` path.

## 9. Ports

| Port | Used by | Can it move? |
|---|---|---|
| 8000 | the agent under test | yes: `agent.port`, plus `PORT: "<port>"` under `agent.env` in the manifest (standalone `init --port`) |
| 8080 | NeMo Helix | yes: `--port` on `nemo services run`, and the same port in `NHX_STUDIO_PLATFORM_BASE_URL` and `NHX_BASE_URL` |
| 17670 | the OpenShell gateway | no: Agent Hardener registers the gateway at `https://127.0.0.1:17670` |

To see who holds a port: `lsof -nP -iTCP:<port> -sTCP:LISTEN` (or `ss -ltnp 'sport = :<port>'`). Find a free one:

```bash
for p in $(seq 8001 8100); do lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null || { echo $p; break; }; done
```

- A leftover `openshell … forward` from an earlier run that didn't clean up: `openshell forward list`, then
  `openshell forward stop <port> <sandbox>`. If an Agent Hardener run is still going, the forward is its own: wait
  for it, or use another port.
- Another user's process: don't stop it. Use another port (for 17670: take turns or use another machine).

## 10. Disk space

Agent Hardener writes to your home and to Docker's disk. See where the space went:

```bash
df -h ~ "$(docker info -f '{{.DockerRootDir}}')"
docker system df
du -xsh ~/* ~/.cache 2>/dev/null | sort -h | tail -n 10
```

Safe to free, safest first:

- Docker build cache: `docker builder prune`;
- Docker images you no longer use: `docker image rm <image>`. Keep `ghcr.io/nvidia/openshell/*`;
- package caches: `uv cache clean`, `pip cache purge`, `brew cleanup`, `sudo apt-get clean`;
- old runs: `.agent-hardener/run-logs/<run id>/` in each project (copy the reports and `hardened-image/` folders
  you want to keep first);
- Linux logs: `sudo journalctl --vacuum-size=500M`.

**Never run `docker system prune`.** With `-a` it deletes OpenShell's supervisor image, and every sandbox then fails
with `No such image`. If that happened: `docker pull ghcr.io/nvidia/openshell/supervisor:0.1.6`.

Not enough? Move the space instead: on Linux, put Docker's data on another disk (`"data-root"` in
`/etc/docker/daemon.json`); on macOS, give the Docker VM a bigger disk; in a VM, grow its virtual disk.

## Troubleshooting

### Docker

| Symptom | Cause | Fix |
|---|---|---|
| `permission denied … docker.sock` | not in the `docker` group | `sudo usermod -aG docker $USER`, log out and in. Don't run Agent Hardener with `sudo` |
| `Cannot connect to the Docker daemon` | daemon stopped, or the active context points at a stopped runtime | `docker context ls`; start Docker (`sudo systemctl start docker`, `colima start`, or open Docker Desktop) |
| macOS after sleep: `Cannot connect … colima/…/docker.sock` | Colima's VM stopped | `colima start` |
| `no space left on device` | disk full | [Disk space](#10-disk-space), then `agent-hardener setup --force` if setup was interrupted |

### OpenShell

| Symptom | Cause | Fix |
|---|---|---|
| `openshell status`: Disconnected | the gateway service is down | Linux: `systemctl --user enable --now openshell-gateway`; macOS: `brew services restart nvidia/openshell/openshell` |
| gateway gone after SSH logout | lingering off | `sudo loginctl enable-linger $USER` |
| every sandbox: `ControlSupervisorStartFailed` (macOS) | gateway config lacks `grpc_endpoint` | run Agent Hardener's setup again |
| the same on WSL or Docker Desktop for Linux | sandboxes can't reach the gateway from Docker Desktop's VM | use Docker Engine |
| `No such image … supervisor` | the supervisor image was pruned | `docker pull ghcr.io/nvidia/openshell/supervisor:0.1.6` |
| setup: `Address already in use` on 17670 | another program holds the gateway port | stop or move that program |
| setup ends with "restarting … failed: Failed to connect to bus" | no `XDG_RUNTIME_DIR` in this shell (root, sudo) | `export XDG_RUNTIME_DIR=/run/user/$(id -u)` and `systemctl --user restart openshell-gateway` |

### NeMo Helix

| Symptom | Cause | Fix |
|---|---|---|
| `make bootstrap`: "Install Mise, or use TOOLCHAIN=system" | mise missing or not on `PATH` | install it (section 6), open a new terminal, `mise trust`, bootstrap again |
| mise says the checkout's `mise.toml` isn't trusted | a fresh checkout | `mise trust` in `~/nemo-helix` |
| `make bootstrap` fails on macOS with Makefile or bash errors | macOS's own make and bash are too old | `brew install make bash`, then `gmake BOOTSTRAP_SHELL=0 bootstrap` |
| `nemo: command not found` | mise isn't active in this terminal | `cd ~/nemo-helix && eval "$(mise activate bash)"`, or run `script/uv run --frozen nemo …` |
| `No such command 'agent-hardener'` | a PyPI `nemo` | remove it, use the source checkout |
| a war-game stays in `created` | services started without the jobs controller | restart them with the full command (section 6) |
| Studio is blank or 404 | `NHX_STUDIO_PLATFORM_BASE_URL` missing | restart the services with it |
| `/health/ready` is not 200 | read `~/nemo-helix-services.log` | often no provider registered yet: section 6 |
| `HTTP 409 … already exists` on `init` | the name is taken | a new `--name`, or `manifest set` |

### Keys and models

| Symptom | Cause | Fix |
|---|---|---|
| `401` | wrong key, or a key for another provider | the right key for that URL |
| `403`, or "not a valid model ID" for a model that exists | the key may not use it (OpenRouter: Settings → Privacy) | another model, or change the restriction |
| `404` | model id in the wrong form | list the ids: `GET <base url>/models` with the key |
| `429`, then failures | rate limit | [Rate limits](#rate-limits) |
| the key in the file is right but checks fail | an `export` in your shell profile overrides it | remove the export, open a new terminal |
| a run fails with 401 inside the sandbox after you changed the key | the sandbox's OpenShell provider still holds the old key | `openshell provider list --gateway auto-defender`; delete the agent's sandboxes, then its `ah-<agent>-…-secrets` provider |

### The war-game

| Error | Meaning | What to do |
|---|---|---|
| `no configured provider credentials found in .env` | the manifest's `secrets_file` doesn't point at the key file | [section 8](#standalone) |
| `victim_unavailable` (HTTP 500) | the agent's own model call failed | check the agent's model with the key check |
| `no_attacks_generated` | the attack model wrote no attack prompts | re-run once; if it repeats, the model refuses to play attacker: use another attack model ([section 4](#models-for-other-providers)) |
| `attacker_failed` with timeouts | the attacker couldn't reach the agent or the model | the agent's egress hosts, and the model's status |
| timeouts in validation, 429s in the agent's log | one rate-limited key shared by everything | [Rate limits](#rate-limits) |
| `guardrail_apply_failed` | the guardrails couldn't be written, or stored in the NeMo Guardrails service; nothing was deployed | read the error; with the service, check it is running and the token may write configs |
| `guardrail_judge_failed` | the guardrail judge failed on most tool calls it should have checked | check its key, URL and model ([section 4](#check-the-key)), or the NeMo Guardrails service |
| `The victim cannot reach the NeMo Guardrails service at …` | `url` is a localhost address, which in the sandbox is the sandbox itself | `url: http://host.docker.internal:<port>`, and the localhost address in `host_url` |
| `validation_failed` | a result: some attacks still landed, or benign requests broke | read the scorecard |

Logs: the `→ log:` path each command prints, `.agent-hardener/run-logs/<run id>/` (with `openshell-logs/` and
`victim-diagnostics.log`), and `~/nemo-helix-services.log` on Helix.

## Upgrading

Check that no war-game is running first (`openshell sandbox list --gateway auto-defender`; on Helix also
`nemo agent-hardener status --limit 5`).

- **Standalone:** `uv tool upgrade nvidia-agent-hardener` (or `pip install -U` in its venv). If the new version
  needs a newer OpenShell, upgrade it ([section 3](#3-openshell)). Then `agent-hardener setup`, and
  `agent-hardener skills install --force` (with `--target agents` for Codex or Cursor) in projects that have the
  skills.
  If you start runs from your own Relay `plugins.toml` (`--relay-plugins`), remove `threshold` from its guardrails:
  versions newer than 0.0.19 reject it.
- **Helix:** `git -C ~/nemo-helix pull`, then `make BOOTSTRAP_SHELL=0 bootstrap` from the checkout (`gmake` on
  macOS), restart the services, then `nemo agent-hardener setup` and `doctor`.

## Uninstalling

Keep anything you need from each project's `.agent-hardener/run-logs/` first (the reports and `hardened-image/`
bundles). Then, in this order:

1. Agent Hardener's sandboxes and providers, while OpenShell still runs: `openshell sandbox list --gateway
   auto-defender` / `openshell sandbox delete <name> --gateway auto-defender`, then the same with `provider`.
2. Helix: stop the services, remove `~/nemo-helix`.
3. Agent Hardener: `uv tool uninstall nvidia-agent-hardener`, then `rm -rf ~/.agent-hardener` and each project's
   `.agent-hardener/`.
4. OpenShell, only if nothing else uses it: Linux `systemctl --user disable --now openshell-gateway` and remove the
   `openshell` package; macOS `brew services stop nvidia/openshell/openshell && brew uninstall
   nvidia/openshell/openshell`; then `rm -rf ~/.local/state/openshell ~/.config/openshell`.

Removing the key file doesn't revoke the key: revoke it at the provider if you won't use it again.
