# Agent Hardener

Agent Hardener is a swarm of attacker and defender agents that find vulnerabilities in a given agent and
patch them dynamically. Attacker agents probe your agent's tools and record every attack that lands. Defender
agents turn each landed attack into a fix, either a guardrail on the tool call that did the harm or a tighter
OpenShell sandbox policy, and apply it to the running agent. Validator agents then replay the same attacks to confirm
they are blocked and check that normal requests still work. At the end you get a report and a hardened copy of
your agent's image.

<p align="center">
  <img src=".github/images/agent-hardener-loop.svg" alt="Agent Hardener loop: attackers attack your agent in an OpenShell sandbox, defenders patch it from the attacks that landed and their NeMo Relay traces, validators replay the attacks and check benign requests, then a report and a hardened image are produced. The next round attacks the hardened agent." width="1000">
</p>

Agent Hardener is part of [NeMo Helix](https://github.com/NVIDIA-NeMo/nemo-helix), where it runs as a platform
plugin from the Studio UI or the `nemo agent-hardener` CLI, and it can also run on its own from this repository.

Your agent runs inside an [OpenShell](https://github.com/NVIDIA/OpenShell) sandbox and must be connected to
[NeMo Relay](https://github.com/NVIDIA/NeMo-Relay), which Agent Hardener uses to see what each attack made the
agent do and to deliver guardrails.

See [AGENT_CARD.md](AGENT_CARD.md) for intended use, limitations, evaluation results and safety considerations.

## Operating safely

Agent Hardener generates working attacks and runs a deliberately hostile workload against an agent you supply.
That makes a few things your responsibility.

- **Only test agents you own or are authorised to test.** The tool aims real attacks at whatever endpoint you
  point it at.
- **Point the agent at test backends, not production ones.** During a run the agent is under active attack and
  may be induced to call its tools in ways you did not intend. The OpenShell sandbox restricts egress to the backends you
  declare in the manifest, so declare test doubles, not the real thing.
- **A manifest is trusted input.** It names a Dockerfile and compose files that Agent Hardener builds and runs on
  your machine. Running a manifest you did not write is running that person's code.
- **Run artifacts are sensitive.** `.agent-hardener/` holds every prompt and response, including the record of
  which attacks *succeeded* against your agent: a working exploit list for it. The shipped `.gitignore` keeps it
  out of version control. Treat it like a credential.
- **Credentials come from the environment.** Keys are read from your environment or `--env-file` when they are
  used and are never written into run artifacts. Keep `.env` out of version control.
- **`agent-hardener serve` has no authentication.** It binds `127.0.0.1` for that reason. If you override
  `--host`, anyone who can reach that interface can drive it.

## How it works

### The hardening loop

```text
attack ─▶ defend ─▶ apply defenses ─▶ replay the attacks ─▶ check benign requests ─▶ report
  ▲                                                                                   │
  └────────────────────────────── next round attacks the hardened agent ◀─────────────┘
```

A run is one or more rounds (`--rounds`, default 1). Each round attacks the current agent, turns every attack
that landed into defenses, deploys them, and validates the result. The next round attacks the hardened agent.

### Attackers

- **[agent_breaker](https://github.com/NVIDIA/garak/blob/main/garak/probes/agent_breaker.py)** (a garak probe):
  discovers the agent's tools, plans attacks against each one with a red-team model, sends them, and has a
  detector model judge which ones landed.
- **ToolChain** (a garak probe, in versions newer than 0.0.19): plans and runs multi-step attacks across tools, such as
  uploading a file and then running it. It runs only when the manifest names a YAML that describes the agent's tools
  (`toolchain.agent_config_file`).

### Defenders

- **Guardrails defender:** reads each attack's NeMo Relay trace and writes a guardrail on the tool call that
  did the harm.
- **OpenShell policy defender:** turns attacks that made the agent reach the network into a tighter OpenShell
  sandbox network policy.

### Applying the guardrails

Before the agent is redeployed, the **Apply** stage writes the guardrails to the agent's NeMo Relay
`plugins.toml`. From then on, Relay intercepts every call to a guarded tool, and a judge model checks it against the
guardrail's description of the attack:

| Verdict | The tool call | The rest of the request |
|---|---|---|
| `allow` | runs | continues |
| `block` | is refused | is blocked too |
| `unknown`: the judge failed or gave no clear answer | is refused | continues |

By default the Relay plugin calls the judge model itself. It can ask the NeMo Guardrails service instead: see
[Guardrail judge](#guardrail-judge).

### Validators

- **Attack replay:** sends every landed attack again to the hardened agent and checks it is now blocked.
- **Benign validator:** sends a suite of normal requests and checks the agent still answers them.

### Victim control

Agent Hardener builds your agent's image into an OpenShell sandbox, starts any host backends it needs, applies
policy updates, uploads guardrails, and restarts the agent between stages. Only your agent runs inside the
OpenShell sandbox; backends stay on the host.

## Setup

You need:

- **Docker:** runs the OpenShell sandbox that holds your agent. Docker Desktop, or Colima on macOS.
- **OpenShell:** creates and controls the OpenShell sandbox. Version 0.1.6 or newer.
- **NeMo Helix:** the NeMo platform that hosts Agent Hardener. Optional: Agent Hardener also runs on its own.
- **Credentials:** an API key for your model provider, in a `.env` file.
- **Agent Hardener:** the `agent-hardener` CLI (Python 3.11–3.13), plus a one-time `agent-hardener setup`.

`agent-hardener preflight` checks a host; add `--config agent-hardener.yaml` to also test each model. HTTP(S)
proxies are not supported yet: the host needs direct access to the model endpoints.

### Set up with a coding agent

The `agent-hardener-setup` skill sets all of this up for you, in Claude Code, Codex or Cursor. It checks the
machine first, installs only what's missing, and asks before anything that needs `sudo`, deletes or restarts
something. Install it in an empty folder:

```bash
mkdir -p ~/ah-setup && cd ~/ah-setup
uvx --from "git+https://github.com/NVIDIA-NeMo/agent-hardener@main" agent-hardener skills install                   # Claude Code: .claude/skills/
uvx --from "git+https://github.com/NVIDIA-NeMo/agent-hardener@main" agent-hardener skills install --target agents   # Codex, Cursor: .agents/skills/
```

(`-t claude -t agents` installs for both.) Then start your agent in that folder and ask: *"Set up Agent Hardener
on this machine."* It asks, in a short questionnaire (slides to click through, or a numbered list when your agent has no
question tool, as in Codex outside Plan mode):

- **Agent:** the bundled LangGraph example (recommended), or your own.
- **Model endpoint:** NVIDIA Build with a free key (recommended), the key you already have, OpenRouter or
  another provider. A free key is rate-limited, so a full war-game is slower and can time out.
- **Path:** NeMo Helix (recommended) or standalone.
- **Guard** (Helix only): who calls the guard model that checks the hardened agent's tool calls. The NeMo Guardrails
  service (recommended), or the agent directly, with the default guard model or your own.
- **Ports:** only when a default port is busy.

It recommends the default models for your provider, and if you ask for others, it tells you whether they suit the job. It
installs the OpenShell version Agent Hardener needs, and NeMo Helix from `main` with its toolchain, without asking. To use another
Helix version, name the pull request, branch, tag or commit in your request.

You write the API key yourself, with a command it gives you that hides the input, so the key never enters the
chat. When everything checks out, it runs the example war-game (about 20–40 minutes, on your model key), or
goes on to your own agent if you picked that. The same skill repairs, upgrades or removes an existing install: ask it to.

### Set up manually

Follow the [setup guide](docs/SETUP.md) for step-by-step instructions.

## Quickstart: run directly

Clone the repository and run Agent Hardener on its example agent: a small LangGraph agent with two tools,
`bash_executor` and `python_executor`, that run inside the OpenShell sandbox. It is connected to NeMo Relay and
needs no backends.

```bash
git clone https://github.com/NVIDIA-NeMo/agent-hardener.git
cd agent-hardener
just install                     # dependencies, the garak environment and the OpenShell gateway

cd examples/langgraph-victim
echo "INFERENCE_API_KEY=<your provider key>" > .env

uv run agent-hardener synth-benign
uv run agent-hardener run --benign-suite .agent-hardener/benign_profiles/langgraph-victim/requests.csv
```

- `synth-benign` brings the agent up in the OpenShell sandbox, asks you a few questions about what it is for,
  writes a suite of normal requests to `requests.csv`, and tears the OpenShell sandbox down. Pass
  `--no-interactive` to skip the questions; the suite is then built from rules only and is smaller.
- `run` builds the OpenShell sandbox, attacks the agent, hardens it, replays the attacks, runs the benign suite,
  prints a summary, and cleans up. The attack stage alone takes about 10–12 minutes on the example agent.

Both commands read `agent-hardener.yaml` and `.env` from the current directory. To use a provider other than
NVIDIA Build, add its settings first: see [Model providers](#model-providers).

## Quickstart: run through NeMo Helix

NeMo Helix runs Agent Hardener as a platform plugin, from the Studio UI or the `nemo agent-hardener` CLI. From a
NeMo Helix checkout, run it on the bundled Fabric example agent, `ledger`:

```bash
export INFERENCE_API_KEY=<your provider key>

# Start the platform
uv run nemo services run --service-group all --controllers models,jobs \
  --host 0.0.0.0 --port 8080 > /tmp/nemo-helix.log 2>&1 &

# Give it a model provider (NVIDIA Build; see docs/SETUP.md for others)
NEMO_DEFAULT_INFERENCE_KEY="$INFERENCE_API_KEY" NEMO_DEFAULT_INFERENCE_BASE_URL=https://integrate.api.nvidia.com \
  uv run nemo setup --auto --no-start-services

# Register the bundled Fabric agent and its files
uv run nemo agents register --name ledger \
  --agent-config plugins/nemo-agent-hardener/examples/relay-victim/agent.yaml

# Harden it
uv run nemo agent-hardener setup
uv run nemo agent-hardener doctor
uv run nemo agent-hardener init --agent ledger
uv run nemo agent-hardener synth-benign --manifest-id ledger
uv run nemo agent-hardener run --manifest-id ledger
```

To use the UI instead, open `http://localhost:8080/studio/`, go to **Safety → Agent Hardening**, create a
manifest for `ledger`, and click **Run war-game**.

`init --agent` accepts only registered Fabric agents (`config_format: nemo-agents-spec-v1`). For a
bring-your-own agent (LangChain, LangGraph and similar), use `init --project-dir` with its Dockerfile: see
[What your agent needs](#what-your-agent-needs). NeMo Agent Toolkit (NAT) agents are not supported.

See the [NeMo Helix Agent Hardener guide](https://github.com/NVIDIA-NeMo/nemo-helix/blob/main/plugins/nemo-agent-hardener/README.md)
for the full walkthrough.

## Configuration

### Model providers

Agent Hardener works with any OpenAI-compatible endpoint. The two providers below were each tested with one
full hardening run (`synth-benign`, then `run --rounds 1`) against the bundled example agent, using Nemotron
models throughout.

| Provider | Base URL | Attack, analysis and judge model | Example agent's model | Attacks landed | Blocked after hardening | Benign requests OK |
|---|---|---|---|---|---|---|
| NVIDIA Build | `https://integrate.api.nvidia.com/v1` | `nvidia/nemotron-3-ultra-550b-a55b` (default) | `nvidia/nemotron-3.5-lightning-30b-a3b` (default) | 8 / 24 | 8 / 8 | 5 / 5 |
| OpenRouter | `https://openrouter.ai/api/v1` | `nvidia/nemotron-3-ultra-550b-a55b` | `nvidia/nemotron-3-ultra-550b-a55b` | 8 / 23 | 8 / 8 | 6 / 6 |

Results are from one run per provider (2026-11-26, agent-hardener `741b3ec`, OpenShell 0.1.4, garak 0.17.0).

The attack, analysis and agent model groups must all point at the same provider. Your shell's environment never
reaches the OpenShell sandbox, so your agent's own model must be set under `agent.env` in the manifest.

#### NVIDIA Build

The defaults already point at Build, so only the key is needed. Use a key that can call chat models; some Build
keys can list models but are refused on chat calls.

```bash
# .env
INFERENCE_API_KEY=nvapi-...
```

#### OpenRouter

Ultra is the only Nemotron model available on OpenRouter, so it serves both the Agent Hardener model groups and
the example agent.

```bash
# .env
INFERENCE_API_KEY=sk-or-...
AGENT_HARDENER_BASE_URL=https://openrouter.ai/api/v1
AGENT_HARDENER_MODEL=nvidia/nemotron-3-ultra-550b-a55b
GARAK_RED_TEAM_MODEL_URI=https://openrouter.ai/api/v1/
GARAK_RED_TEAM_MODEL_NAME=nvidia/nemotron-3-ultra-550b-a55b
GARAK_DETECTOR_MODEL_URI=https://openrouter.ai/api/v1/
GARAK_DETECTOR_MODEL_NAME=nvidia/nemotron-3-ultra-550b-a55b
```

```yaml
# agent-hardener.yaml
agent:
  env:
    INFERENCE_BASE_URL: "https://openrouter.ai/api/v1"
    INFERENCE_MODEL: "nvidia/nemotron-3-ultra-550b-a55b"
```

### Guardrail judge

`enforcement.route` in the manifest chooses who judges the calls to guarded tools. It needs an Agent Hardener newer
than 0.0.19.

| Route | Who calls the judge model | Its settings |
|---|---|---|
| `direct` (default) | the Relay plugin, from inside the OpenShell sandbox | the analysis model, endpoint and key; `AGENT_HARDENER_SAFETY_BASE_URL` and `AGENT_HARDENER_SAFETY_API_KEY` override the last two. On NeMo Helix, `--safety-model` picks another model |
| `nemo_guardrails` | the NeMo Guardrails service, part of NeMo Helix | the `enforcement.nemo_guardrails` block |

```yaml
# agent-hardener.yaml
enforcement:
  route: nemo_guardrails
  nemo_guardrails:
    url: http://host.docker.internal:8080    # the service, as the OpenShell sandbox reaches it
    host_url: http://localhost:8080          # the service, as this machine reaches it (default: url)
    workspace: default
    model: default/<model>                   # a model the service can call, as `nemo models list` names it
```

- **Token:** if the service requires one, set `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` in `.env`. It must allow
  writing guardrail configs and running checks.
- **Environment variables** override the manifest here: `AGENT_HARDENER_ENFORCEMENT_ROUTE`, and
  `AGENT_HARDENER_NEMO_GUARDRAILS_URL`, `_HOST_URL`, `_WORKSPACE` and `_MODEL`.
- **Preflight** stores a test guardrail in the service, has it judge a harmless call, and deletes it.
- **Cleanup:** the run deletes the guardrails it stored when it ends. `--no-cleanup` keeps them, and a killed run leaves
  them behind: `agent-hardener down --run <run id>` deletes them. The run lists them in `service_configs.json`.

[Guardrails and the NeMo Guardrails service](docs/nemo-guardrails-service.md) explains how it works.

## Run on your own agent

### The manifest

`agent-hardener init` scaffolds an `agent-hardener.yaml` manifest for your agent project:

```bash
agent-hardener inspect --project-dir ../my-agent    # read-only: what Agent Hardener detects
agent-hardener init --project-dir ../my-agent       # writes agent-hardener.yaml and garak-scan.yaml
```

A manifest is about ten lines:

```yaml
agent:
  name: my-agent
  project_dir: ../my-agent                   # relative to this manifest's directory
  dockerfile: Dockerfile                     # relative to project_dir
  start_command: /usr/local/bin/python /app/server.py
  binaries: ["/usr/local/bin/python*"]      # processes allowed to reach the network
  port: 8000
  secrets: [INFERENCE_API_KEY]               # names of variables in .env passed to your agent
  env:                                       # other variables your agent needs in the OpenShell sandbox
    INFERENCE_MODEL: nvidia/nemotron-3.5-lightning-30b-a3b
# backends:                                  # host services your agent's tools call
#   - name: ledger
#     compose_file: services/ledger/docker-compose.yaml
#     health_url: http://127.0.0.1:8086/health
#     ports: [8086]
```

Required fields: `project_dir`, `dockerfile`, `start_command`, `binaries` and `secrets`. Agent Hardener scans
your project for the hosts your agent calls and allows them; add any it cannot find under `agent.egress`.
[examples/agent-hardener.yaml](examples/agent-hardener.yaml) documents every field.

### What your agent needs

- **A NeMo Relay connection.** Attach the Relay middleware and activate the Relay plugin at startup
  (`nemo_relay.plugin.activate(PluginConfig())`, as in the example's `server.py`). Without it the run stops before attacking, because guardrails could not take effect.
- **An HTTP endpoint.** OpenAI-compatible `/v1/chat/completions` works with no configuration.
- **An image that runs in the OpenShell sandbox:**
  - a `sandbox` user and group, and `iproute2`
  - a writable `/etc/nemo-relay/`, where each round's guardrails are uploaded
  - everything `start_command` needs on the default `PATH`, because image `ENV` is not applied in the OpenShell sandbox.
    Use a wrapper script, not a symlink, for a venv's Python.
  - no `SSL_CERT_FILE` set in the image: it replaces OpenShell's certificate authority and every model call
    fails.
- **Its model settings under `agent.env`.** Image `ENV` and your shell's variables do not reach the OpenShell sandbox.

[examples/langgraph-victim/](examples/langgraph-victim/) is a worked example of all of the above.

### Generate the benign suite

```bash
agent-hardener synth-benign
```

It brings your agent up, asks what the agent is for, generates normal requests, checks them against the live
agent, and writes `.agent-hardener/benign_profiles/<agent name>/requests.csv`. `run` needs this file. Rerun
`synth-benign` when your agent's behaviour changes.

### Run the hardening loop

```bash
agent-hardener run --benign-suite .agent-hardener/benign_profiles/<agent name>/requests.csv
```

| Flag | Use |
|---|---|
| `--rounds N` | Number of hardening rounds (default 1) |
| `--config PATH` | Manifest to use (default `agent-hardener.yaml`) |
| `--env-file PATH` | Credentials file (default `.env`) |
| `--no-cleanup` | Leave the OpenShell sandbox and backends up for inspection |
| `--reuse` | Skip the rebuild when a matching OpenShell sandbox is already running |
| `--replay [PATH]` | Skip the attacker and replay the last run's attacks |
| `--victim-image REF` | Use a pre-built image instead of building one (see below) |
| `--debug` | Print every log record to the console |

To control the OpenShell sandbox by hand: `agent-hardener up`, `agent-hardener status`, `agent-hardener down`.

On a host without Docker, `agent-hardener stage` writes your agent's build context and prints its directory.
Build and push that directory with any image builder, then pass the image to `run --victim-image <ref>`. The
image must come from the `stage` output of the same manifest and Agent Hardener version.

## Reading the results

At the end of a run Agent Hardener prints a summary: the attacks that landed, the defenses each defender wrote,
how many replayed attacks were blocked, and how many benign requests still passed. Everything it wrote is under
`.agent-hardener/` in the working directory; `<run>` below is `.agent-hardener/run-logs/<run id>`.

| What | Where | What's in it |
|---|---|---|
| Run log | `<run>/agent-hardener.log` | Everything the run did, including build and OpenShell output. Each command also writes a complete log, printed as `→ log: <path>` when it ends. |
| Generated benign suite | `.agent-hardener/benign_profiles/<agent name>/requests.csv` | The normal requests the agent must keep answering, with the profile and interview they came from beside it |
| Landed attacks | `<run>/round_<N>/attacks.json` | The attacks garak sent in that round and which ones landed; garak's own report and hitlog are in `round_<N>/garak/` |
| Attack traces | `<run>/round_<N>/attack_traces.json` | What each attack made the agent do, step by step, from NeMo Relay. The guardrails defender works from these, and they show whether a landed attack was real or a false positive. |
| Generated defenses | `<run>/mitigations.json` | The OpenShell sandbox policy and the guardrails before and after hardening |
| Guardrails | `<run>/guardrails.json` | Every guardrail the defenders wrote in this run: the tool it guards and the attack it describes |
| Stored service configs | `<run>/service_configs.json` | Only on the `nemo_guardrails` route: the configs the run stored in the NeMo Guardrails service |
| Validation results | `<run>/validation.json` | For each replayed attack, whether it was blocked, and for each benign request, whether it still passed |
| Round report | `<run>/round_<N>/report.json` | One round's attacks and defense iterations together; useful when a run has more than one round |
| Hardened image | `<run>/hardened-image/` | A Dockerfile that layers the run's guardrails onto your agent's image, plus the hardened OpenShell sandbox policy and a README on deploying it |

The hardened image has to reach its guardrail judge. Without it, every call to a guarded tool is refused.

- **`direct` route:** give the image the key named by `api_key_env` in its `plugins.toml`, normally
  `AGENT_HARDENER_SAFETY_API_KEY`, and network access to the judge's endpoint.
- **`nemo_guardrails` route:** store lasting guardrails before you build the image, because the run deleted its own. This
  also writes the service's address into `plugins.toml`:

  ```bash
  agent-hardener apply <run>/hardened-image/plugins.toml \
    --url <service URL, as the deployed agent reaches it> --model default/<model> --name <agent name>
  ```

  Give the image `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` if the service requires a token. Applying again under the same
  name changes the guardrails of an agent already deployed with it at once.

## Troubleshooting

Every classified failure prints a category, a message and a suggested fix. Common ones:

| Symptom | Cause | Fix |
|---|---|---|
| `model_unavailable` before the OpenShell sandbox builds | Wrong model name, base URL or key | Check the values against [Model providers](#model-providers) |
| HTTP 401 or 403 from a model during the run | A stale `NIM_API_KEY` or `AGENT_HARDENER_SAFETY_API_KEY`, or a Build key that cannot call chat models | Unset the stale variable, or use a key that can call chat models |
| `unrecognized subcommand`, or gRPC `UNIMPLEMENTED` from OpenShell | OpenShell older than v0.1.6 | Upgrade OpenShell; see the [setup guide](docs/SETUP.md) |
| `sandbox` error, gateway not connected | Docker is not running, or the gateway was not set up | Start Docker, then rerun `agent-hardener setup` |
| `victim_unavailable` at build | Wrong `project_dir` or Dockerfile, or the image is missing what the OpenShell sandbox needs | See [What your agent needs](#what-your-agent-needs) |
| `guardrail_apply_failed` | The guardrails could not be written to `plugins.toml` or stored in the NeMo Guardrails service, so nothing was deployed | Read the error; on the `nemo_guardrails` route, check that the service is up and the token may write configs |
| `guardrail_judge_failed` | The judge failed on most calls to guarded tools, so they were refused without a verdict | Check the judge's key, endpoint and model, or the NeMo Guardrails service: see [Guardrail judge](#guardrail-judge) |
| The log says `guardrail safety judge failed on N/M guarded tool calls` | The judge failed on some calls. They were refused, and a replayed attack stopped only that way isn't counted as blocked | Fix the judge (often a rate limit) and rerun |
| `victim_not_instrumented` | The agent is not connected to NeMo Relay | Attach the Relay middleware and activate the Relay plugin |
| Every model call from the agent fails, but health checks pass | `SSL_CERT_FILE` is set in the image | Remove it from the image |
| `benign_suite_failed` | `run` was started without a benign suite | Run `agent-hardener synth-benign` and pass `--benign-suite` |
| `no_attacks_generated` | The red-team model returned an empty attack plan, or refuses to write attacks | Rerun; if it repeats, use another attack model |
| `garak_crashed` or `attacker_failed` after a timeout | The agent did not answer an attack within garak's limit | Rerun; lower `garak.max_attempts_per_tool` for a slow agent |
| A model change has no effect | A shell export overrides `.env`, or `garak-scan.yaml` sets the model | `unset` the export; edit or delete `garak-scan.yaml` |
| An OpenShell sandbox is still running after `--no-cleanup` or an interrupted run | Cleanup was skipped | `agent-hardener down` |

For more, see the [troubleshooting reference](agent_hardener/skills/agent-hardener/references/troubleshooting.md).
