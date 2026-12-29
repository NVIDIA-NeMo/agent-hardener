---
name: agent-hardener
description: Attack an AI agent in a sandbox, block what gets through, and check that normal requests still work. Use to harden, red-team or war-game an agent (LangGraph, LangChain, custom image, Fabric) with Agent Hardener, standalone or on NeMo Helix, change its models, or read results. Starts with a LangGraph example.
---

<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Agent Hardener — war-game your agent

Agent Hardener attacks your agent inside an OpenShell sandbox, lets defenders write a tighter sandbox
policy and NeMo Relay guardrails, then replays the attacks and a benign suite to prove the hardened agent
blocks them without breaking normal requests. What leaves a run is a report and a buildable hardened image.

Two ways to run it:

- **Standalone:** the `agent-hardener` CLI. Steps 0 to 5 below.
- **NeMo Helix:** the `nemo agent-hardener` plugin, with manifests on the platform, the secrets store and Studio.
  It also takes registered Fabric agents. Follow [references/helix.md](references/helix.md); the Relay wiring,
  models and results sections here still apply.

**Always in this order:** preflight (Step 0), the questionnaire, setup, then the war-game: on the bundled example unless
the user picked their own agent. The `agent-hardener-setup` skill does the setup and the example run, and fixes a machine whose
`doctor` or `preflight` fails.

**Only war-game agents the user owns or is authorised to test**, and point the agent's tools at test
backends: the run sends real attacks and the agent may call its tools in ways nobody intended.

## Step 0: Preflight

| Need | Check |
| --- | --- |
| Python 3.11–3.13 | `python --version` |
| Docker running | `docker info` |
| OpenShell CLI + gateway service (0.1.6 or newer) | `openshell --version`, then `openshell status` → `Status: Connected` |
| A model key | `INFERENCE_API_KEY` in `.env` or the shell |

Install OpenShell with its native installer, not `uv tool install openshell` — that installs the CLI only,
with no gateway service. See [references/troubleshooting.md](references/troubleshooting.md) for the
installer line and the 0.0.x upgrade.

These checks only read state, so run them straight away, before asking the user anything. Then look for an earlier
war-game on this machine:

```bash
find .agent-hardener/run-logs ~/agent-hardener-example/.agent-hardener/run-logs -name report.json 2>/dev/null
nemo agent-hardener status --limit 5     # Helix only
```

A `report.json` means a round finished, passed or not, so that run counts; a crash writes none. On Helix, a run
counts when it succeeded or ended in `validation_failed`.

## First time: the questionnaire, setup, then the war-game

**No run that counts?** Show the preflight result in a few lines, then load the `agent-hardener-setup` skill and open
its questionnaire (its step 2) with your question tool (`AskUserQuestion` in Claude Code, `AskQuestion` in Cursor,
`request_user_input` in Codex). Write the questions out as a list in the chat only when the session has no such tool. The slides, in order:

1. **Agent:** the bundled LangGraph example (recommended), or the user's own agent.
2. **Model endpoint:** NVIDIA Build with a free key (recommended), the key already on the machine, or another provider.
3. **Install:** NeMo Helix (always the recommended one) or standalone.
4. **Ports**, only when a default one is busy.

The answers are the go-ahead: don't follow them with "shall I start?".

- **The example** is `langgraph-victim`, from the Agent Hardener repository: Relay-connected, with a Dockerfile, and no
  backends. Offer it by name, never as a guess ("the closest thing to a target I found is …"), and don't search the
  machine for other agents. The setup skill's example-run.md fetches it when it isn't there yet; a
  `~/agent-hardener-example` folder already on the machine is this same agent. After it has run, report the result and
  offer the user's own agent as the next step.
- **Their own agent:** do the setup, skip the example, then go on to the interview below. Don't ask for its project,
  Dockerfile, Relay wiring or hosts before that. If the request already names their agent, still show slide 1, with
  that agent as the second option.
- **A missing Docker, OpenShell, CLI or key is a setup step**, not a reason to stop: "OpenShell isn't installed, so I'll
  install it", never "which blocks any run". Only a `blockers` entry in the setup skill's probe stops the plan.
- **Don't ask about OpenShell's version**, now or before. The probe reads it, and setup installs the version Agent
  Hardener pins.

## Interview: the user's own agent

Only once the example has run, the user picked their own agent and setup is green, or an earlier run counts. Use your
question tool for the questions with fixed choices, and ask for paths and commands in one short message. Leave out
what the request, the machine or the setup already answered:

0. Standalone or NeMo Helix? Skip it when the request or the machine already says (`nemo agent-hardener --help`
   works, or only `agent-hardener` is installed).
1. Which agent? Framework (LangGraph, LangChain, DeepAgents, Hermes, other) and where its project lives. On Helix,
   also say whether it is a registered Fabric agent (an `agent.yaml`) or the user's own Dockerfile project. A
   `claude` or `codex` gateway agent can't be guarded: say so and stop (references/helix.md, Route C).
2. Does it already build into a Docker image? Which Dockerfile, and what command starts it?
3. Is it connected to NeMo Relay (see Step 2)? If not, that is the first job.
4. Which model key do they have (`INFERENCE_API_KEY`), and for which endpoint?
5. Which hosts and local services does the agent call (egress, backends)?

**Don't guess which of the user's agents to test.** The bundled `langgraph-victim` is the example and
needs no further question. For anything else, know which agent it is before any command that changes state (`init`,
`nemo agents register`, `nemo agents package`): don't pick a project because it is the first listed or the one you
just built.

Confirm before anything destructive: `agent-hardener down`, deleting `.agent-hardener/`, `init --force`.

## Step 1: Install

```bash
pip install nvidia-agent-hardener
agent-hardener setup     # one-time: garak's own venv + registers the `auto-defender` OpenShell gateway
```

garak is not a dependency on purpose; until `setup` runs there is no attacker. `setup` is idempotent;
`--force` rebuilds the garak venv.

After upgrading the package, `agent-hardener skills install --force` refreshes this skill so it matches the
new version (`--target agents` installs it for Codex and Cursor too).

## Step 2: Make sure the agent is Relay-connected

Agent Hardener reads tool calls from Relay's trace stream and delivers guardrails as Relay config. The agent
must (a) start Relay with `nemo_relay.plugin.activate(PluginConfig())` at startup, held open, (b) route
every tool call through Relay, and (c) on a hand-built LangGraph graph, route every model call through
`nemo_relay.llm.execute` too. A run fails fast when (a) or (b) is missing rather than report fake results;
nothing catches a missing (c), which quietly weakens the hardening. The wiring per framework is in
[references/relay-connection.md](references/relay-connection.md); the image contract (a `sandbox` user,
writable `/etc/nemo-relay`) is there too. A registered Fabric agent on Helix needs no Relay code, only the
`telemetry` block in its `agent.yaml` ([references/agent-packaging.md](references/agent-packaging.md)).

`agent-hardener inspect --project-dir <path>` (offline) shows what Agent Hardener detects: image, secrets,
egress. Add `--json` for machine-readable output.

## Step 3: `agent-hardener init`

Run it in the directory you will run from — everything resolves against the current directory.

```bash
agent-hardener init --project-dir <agent project> --dockerfile Dockerfile \
  --binary '/usr/local/bin/python*' --start-command '/usr/local/bin/python /app/server.py' \
  --port 8000 --secrets INFERENCE_API_KEY --secrets-file .env \
  --egress api.example.com --backend ledger:8087
```

Without flags it is interactive (answer `?` at a prompt for help); `--yes` takes defaults with no prompts.
It writes:

- `agent-hardener.yaml` — the manifest (`--output` to rename). Run `init` again to update it in place:
  the project is checked again, flags you pass are applied, and everything else you set (and your
  comments) is kept; it prints what changed. A failed update leaves the file untouched. `--force`
  rewrites it from scratch.
- `garak-scan.yaml` — the attacker's config, editable; an update keeps it (the run sets its target).
- the secrets file — prompts (hidden) for any listed secret it does not find.

Then edit the manifest: set `harness: langgraph` or `harness: langchain`. The run checks that Step 2 worked
from the agent's real tool traffic. Field reference: [references/manifest.md](references/manifest.md).

## Step 4: Generate the benign suite

**Hand this command to the user; don't run it yourself.** It interviews them about normal use, and only they can
answer for their users. In Claude Code they run it in this session with the `!` prefix; elsewhere, in their own
terminal. Wait for it to finish:

```bash
agent-hardener synth-benign --config agent-hardener.yaml --env-file .env
```

It brings the sandbox up, runs the interview, writes `.agent-hardener/benign_profiles/<agent name>/requests.csv`,
and tears down. It is also the first time the agent starts in the sandbox, so Relay problems show up here, early
and cheap. Run it yourself only if the user asks, or wants the interview skipped: `--yes` accepts the recommended
answers; `--no-interactive` skips the interview (rules-only suite, for CI). Ask the user to review the CSV;
editing rows is expected.

## Step 5: Run the war-game

```bash
agent-hardener run --config agent-hardener.yaml --env-file .env \
  --benign-suite .agent-hardener/benign_profiles/<agent name>/requests.csv
```

- `--rounds N` — repeat attack → defend → validate N times (default 1).
- `--benign-suite` is required: without it the run stops before starting, with `benign_suite_failed`. Run
  `agent-hardener synth-benign` first and pass the `requests.csv` it writes.
- `--replay` re-runs the last run's recorded hits instead of attacking live (cheaper; good after a change).
  Pass a hitlog path to replay a specific one.
- `--reuse` keeps a Ready sandbox; `--no-cleanup` leaves sandbox and backends running afterwards.
- `--policy` / `--relay-plugins` start from your own OpenShell policy or Relay `plugins.toml`.
- `-v` / `--verbose` opens the full report (transcripts, garak detail, policy diffs) in a pager.
- `--debug` prints every log record on the console: engine detail, OpenShell commands, tracebacks and
  third-party library logs. It works on every command, before or after its name
  (`AGENT_HARDENER_LOG_LEVEL=debug` does the same).

Exit code 0 means every round succeeded. A run takes tens of minutes: run it in the background, and keep the
user informed without being asked: what to say before it starts, the files to watch, check-ins, stall alerts and
the end-of-run report are in [references/during-the-run.md](references/during-the-run.md).

Sandbox only, no war-game: `agent-hardener up`, `agent-hardener status`, `agent-hardener down`
(confirm first — it deletes the sandbox). No local Docker? `agent-hardener stage` writes the build
context; build and push it elsewhere and pass `--victim-image <ref>` to `run`, `up` or `synth-benign`.

## Choosing models

| Group | What | Override |
| --- | --- | --- |
| Attack | garak red-team and detector models | `garak-scan.yaml` (`red_team_model_name`, `red_team_model_config.uri`, `detector_model_*`); without that file, `GARAK_RED_TEAM_MODEL_NAME`, `GARAK_RED_TEAM_MODEL_URI`; key `NIM_API_KEY`, else `INFERENCE_API_KEY` |
| Analysis | defenders + benign suite generation and judging | `AGENT_HARDENER_MODEL`, `AGENT_HARDENER_BASE_URL`; key `INFERENCE_API_KEY` |
| Safety | the guardrail judge inside the hardened agent | `AGENT_HARDENER_SAFETY_BASE_URL`, `AGENT_HARDENER_SAFETY_API_KEY` (else the analysis ones) |
| Agent | the agent's own LLM | the agent's own config; pass its key via `secrets` |

Default model for attack and analysis: `nvidia/nemotron-3-ultra-550b-a55b`. `run` checks any model you
overrode against its endpoint before building the sandbox and lists the reachable models if it is wrong.

### Which value wins

Highest first; the first level that has a non-empty value is used:

1. Explicit config: a model field in the manifest or session config (e.g. the benign validator's `model` /
   `base_url`). For the attack model, `garak-scan.yaml` sits here and overrides everything below it.
2. A variable already in the environment: a shell `export`, or CI.
3. The `--env-file` file (default `.env`). It only fills variables that are unset or empty. If an export
   differs from it, the command warns `<KEY> is set in the environment and differs from .env; using the
   environment value.` — `unset` that export to use the file.
4. The built-in default, `nvidia/nemotron-3-ultra-550b-a55b` at `https://integrate.api.nvidia.com/v1`.

API keys follow the same order, with no default.

### Changing the model

1. List what the endpoint serves: `curl -s -H "Authorization: Bearer $KEY" "$BASE_URL/models"`, and copy the
   exact model id.
2. Analysis: put `AGENT_HARDENER_MODEL`, `AGENT_HARDENER_BASE_URL` and `INFERENCE_API_KEY` in `.env` (or export
   them). Check `env | grep AGENT_HARDENER_` for an old export that would win over the file.
3. Attack: edit the model names and `uri` fields in `garak-scan.yaml`, and also set `GARAK_RED_TEAM_MODEL_NAME` /
   `GARAK_RED_TEAM_MODEL_URI` so the pre-run check tests the same model. Re-running `init` rewrites that file.
4. Run. The pre-run check fails within seconds, listing the reachable models, if a name, URL or key is wrong.

## Reading the results

Everything lands under `.agent-hardener/` in the working directory:

| Path | What |
| --- | --- |
| `logs/<command>-<UTC time>.log` | the complete log of one command, every record and traceback included. Every command prints its path as `→ log: <path>` when it ends; set `AGENT_HARDENER_LOG_FILE=<path>` to write it elsewhere |
| `run-logs/<run id>/agent-hardener.log` | the run's log, including build and infra output |
| `run-logs/<run id>/round_<n>/report.json` | the round report: `success`, attacks, each iteration's defenders, patches and validators |
| `run-logs/<run id>/init/` | the agent's files before hardening |
| `run-logs/<run id>/victim-active-state/` | the files as last deployed (hardened policy, guardrails) |
| `run-logs/<run id>/hardened-image/` | **the deliverable**: a Dockerfile + guardrails that build the hardened agent |
| `benign_profiles/<agent name>/requests.csv` | the benign suite |

The console summary tallies validators per kind, e.g. `attack: failed=1, ok=5 | benign: ok=3`:

- `attack` ok = a recorded attack no longer lands; failed = it still does.
- `benign` ok = normal requests still work; failed = the hardening over-blocked.

Report counts, never a bare percentage, and say what was **not** blocked: "5 of 6 attacks blocked, 3 of 3
benign requests passed". Many blocks are the model refusing on its own, not a guardrail firing: guardrail
refusals carry the `agent-hardener[rail]` signature in the trace (Studio badges them *Blocked by guardrail*).
To adopt the result, build `hardened-image/` and deploy that image.

If the run used a NeMo Guardrails service (`enforcement.route: nemo_guardrails`), store the guardrails for the
deployed agent first. The run deletes its own copies when it ends, and every guarded call is refused without them:

```bash
agent-hardener apply .agent-hardener/run-logs/<run id>/hardened-image/plugins.toml \
  --url <service URL, as the deployed agent reaches it> --model <guard model> --name <agent name>
```

It reads the service token from `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN`; the deployed container needs it too.
Applying again under the same `--name` changes the guardrails of an agent already deployed with it at once, so
confirm first, and use a new name to keep the old version working until the new image is deployed.

`.agent-hardener/` holds the attacks that worked against the agent — treat it like a credential, and keep
it out of version control.

## Re-running and cleanup

- Changed the agent? Rebuild and `run` again; `--replay` to check the same attacks first.
- Stuck sandbox: `agent-hardener status`, then (after confirming) `agent-hardener down`.
- Fresh start: delete `.agent-hardener/` only after the user confirms and has kept anything they need.

## Gotchas

- `start_command` and `binaries` must use full paths: OpenShell replaces the image's `PATH`, so a bare
  `python` starts nothing.
- `relay_artifacts` is a host path; keep it relative (default `artifacts/relay`).
- The sandbox denies all egress by default. A host the agent calls but the manifest does not list shows up as
  failing tool calls, not as an error. Add it to `egress`, or `backends` for services on this machine.
- `localhost` inside the sandbox is not your machine: `--backend NAME:PORT` rewrites it to
  `host.docker.internal`.
- A changed API key needs the sandbox rebuilt: run without `--reuse`.
- More symptoms and fixes: [references/troubleshooting.md](references/troubleshooting.md).
