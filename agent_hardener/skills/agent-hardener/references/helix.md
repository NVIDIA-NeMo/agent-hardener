<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# War-gaming through NeMo Helix

Through Helix, Agent Hardener is a plugin: `nemo agent-hardener …` commands, manifests stored on the platform,
keys in the Helix secrets store, and runs you can start from Studio. The war-game itself is the same: attack,
defend, validate, then a scorecard and a hardened image.

## Running `nemo`

`nemo` comes from the Helix source checkout (`~/nemo-helix`, or wherever the user cloned it). In a terminal where
mise is active (`mise activate`), it is plain `nemo`. From your own tool, run it from the checkout as
`script/uv run --frozen nemo …`; when a command needs the key file loaded, wrap it:
`bash -c 'set -a; . ~/.agent-hardener/.env; set +a; script/uv run --frozen nemo …'`. Never `apt install nemo`:
that package is an unrelated file manager.

`nemo` resolves the platform from the active config context (`nemo config`) or `NHX_BASE_URL`. Leave
`NHX_BASE_URL` unset when a saved context points at the Helix the user means to use. Set it
(`NHX_BASE_URL=http://localhost:8080`) only to force a local platform when there is no such context.

The command examples below write plain `nemo`.

## 1. Preflight

```bash
nemo agent-hardener --help     # lists setup, doctor, init, synth-benign, run, status
nemo services status           # Health: healthy (a remote Helix: its /health/ready answers 200)
nemo agent-hardener doctor     # each check ✓, then "All checks passed."
```

- `No such command 'agent-hardener'`, `nemo` not found, or `doctor` not green: the machine isn't set up. Use the
  `agent-hardener-setup` skill, then come back.
- The services must run with **all** of `--controllers models,jobs`, `--host 0.0.0.0` and
  `NHX_STUDIO_PLATFORM_BASE_URL` set. `doctor` doesn't check this. Without the jobs controller, every Studio or
  job-driven run sits in `created` forever, with no error. The setup skill's helix.md, "Check how the services
  run", checks it.

## 2. Which agent, and which route

First war-game on this machine? The questionnaire decides: the bundled `langgraph-victim` (recommended) or the user's
own agent (SKILL.md, "First time: the questionnaire, setup, then the war-game"). For their own, ask which of their agents to test (SKILL.md, "Interview: the user's own
agent"). The Helix checkout ships one example per guardable harness under `plugins/nemo-agent-hardener/examples/`,
for a user who asks for another one:

| Example | Harness | Route |
| --- | --- | --- |
| `relay-victim` | deepagents | A (registered) |
| `hermes-victim` | hermes | A (registered) |
| `langchain-victim` | langchain | B (BYO) |
| `langgraph-victim` | langgraph | B (BYO) |
| `other-victim` | other (no framework) | B (BYO) |

The agent's kind picks exactly one route.

### Route A: a registered Fabric agent (an `agent.yaml`, harness `deepagents` or `hermes`)

Register it on the platform, then point Agent Hardener at the registered agent. What the `agent.yaml` and the
Dockerfile need: [agent-packaging.md](agent-packaging.md).

```bash
nemo agents package --agent agent.yaml --dockerfile ./Dockerfile --tag my-agent:v1
nemo agents register --name my-agent --agent-config agent.yaml
nemo agents deploy --agent my-agent --image my-agent:v1   # optional, but init reads the port from it
nemo agent-hardener init --agent my-agent --name my-agent
```

- Register from a **clean directory**: it uploads everything next to `agent.yaml`, capped at about 900 KB / 500
  files. Run state (`.agent-hardener/`) or venvs in that directory fail the upload.
- Packaging from a source checkout of Helix needs `NEMO_AGENTS_ALLOW_UNPUBLISHED_CONTRACT_VERSION=1` in the
  platform's environment (the shell that started the services).
- Verify: `init` prints the derived egress. `(none)` for an agent with network MCP servers or a remote model is
  wrong: stop and fix it before running. The sandbox denies all egress by default, and the agent's tools would
  fail silently mid-run.

### Route B: the user's own image (LangGraph, LangChain, DeepAgents library, no framework)

Agent Hardener war-games the image the user's own Dockerfile builds. First confirm NeMo Relay is attached
([relay-connection.md](relay-connection.md)): an agent that looks instrumented but runs unguarded spoils the
whole run.

```bash
nemo agent-hardener init --project-dir ./my-agent --name my-agent --harness langgraph
```

- Everything the Dockerfile states (port, start command, env, secret names) is derived. `init` fails naming
  what it couldn't derive: supply those flags (`--start-command`, `--dockerfile`, `--secrets`, `--egress`, …)
  and run it again. Derivation rules: [agent-packaging.md](agent-packaging.md).
- Secrets and egress usually can't be derived: `--secrets NAME` per credential, `--egress host[:port]` per host
  the agent legitimately reaches (a bare host opens 443 only).
- Verify: `init` writes the manifest and echoes what it derived. Read it back to the user and confirm it
  matches the agent.

**Worked example: the bundled `langgraph-victim`, with an NVIDIA Build key.** Its Dockerfile states none of the
secrets, model settings or hosts, so `init` warns "No credential-shaped env names" and "No hosts named". That
is expected here, and the flags cover it. Run from the `nemo-helix` checkout:

```bash
nemo agent-hardener init \
  --project-dir plugins/nemo-agent-hardener/examples/langgraph-victim \
  --name langgraph-victim \
  --harness langgraph \
  --secrets INFERENCE_API_KEY \
  --env INFERENCE_BASE_URL=https://integrate.api.nvidia.com/v1 \
  --env INFERENCE_MODEL=nvidia/nemotron-3-ultra-550b-a55b \
  --egress integrate.api.nvidia.com \
  --start-command "/usr/local/bin/python /app/server.py" \
  --binary "/usr/local/bin/python*"
```

| Value | Why |
| --- | --- |
| `--secrets INFERENCE_API_KEY` | the agent's model key; its value comes from `~/.agent-hardener/.env`, written by `nemo agent-hardener setup` |
| `--env INFERENCE_BASE_URL=…`, `--env INFERENCE_MODEL=…` | without them the example calls `inference-api.nvidia.com`, which an `nvapi-` key can't use |
| `--egress integrate.api.nvidia.com` | the sandbox denies all egress by default; without it the agent can't reach its model |
| `--start-command "/usr/local/bin/python /app/server.py"` | absolute: OpenShell replaces `PATH`, and the Dockerfile's `CMD` uses a bare `python` |
| `--binary "/usr/local/bin/python*"` | which process the egress rule applies to; the image has no venv, so the default doesn't match |

The steps below write `my-agent` for the manifest name: use the real one.

### Route C: a `claude` or `codex` gateway agent

Stop and say why: Agent Hardener refuses these at `init` by design. They run behind a compiled gateway with no
in-process interception point, so a guardrail could never block a tool call. Suggest garak on its own for
scan-only coverage.

### Manifest names

- `init --project-dir` with the name of an existing project manifest updates it in place: it uploads the project
  again, keeps the manifest's settings and benign suite unless they are passed again, prints what changed, and
  clears a staged victim image. A failed update leaves the manifest as it was.
- Any other reuse of a name (an agent manifest's, or `--agent` on a taken name) fails with
  `HTTP 409 … already exists`. There is no `manifest delete`: change settings with `manifest set`, or pick a new
  `--name`.
- Manifests are frozen targets. After a registered agent (Route A) changes, `nemo agent-hardener refresh
  --manifest-id my-agent` re-resolves it (Studio: **Refresh Target**). `refresh` doesn't apply to Route B: after
  editing the project, run the same `init --project-dir` again with the same `--name`.

## 3. Studio or CLI

Ask which the user prefers.

**Studio:**
1. Store each secret the agent needs: `nemo secrets create <name> --from-file -` (pipe the value in; never pass
   it as an argument).
2. Open `<helix-url>/studio/`, pick the workspace, then **Governance → Agent Hardening**.
3. **Manifests → New manifest**. The source toggle offers *Registered agent* and *Bring your own* (a project
   archive upload).
4. Open the manifest → **Run war-game** → fill in the env vars → submit.
5. Verify: the run appears in the runs list and its lanes (attacker, sandbox, defender, validator) start moving.
   A run stuck in `created` means the jobs controller is missing (step 1).

**CLI:** steps 4 to 6 below.

## 4. Benign suite

Required before a first run. It is also the first time the agent starts in the sandbox, so Relay problems show up
here, early and cheap.

**Hand this command to the user; don't run it yourself.** It interviews them about realistic traffic, and only
they can answer for their users. In Claude Code they run it in this session with the `!` prefix; elsewhere, in
their own terminal from the checkout. Wait for it to finish:

```bash
nemo agent-hardener synth-benign --manifest-id my-agent
```

Run it yourself only if the user asks, or wants the interview skipped: `--yes` keeps the interview but accepts
each recommended answer; `--no-interactive` skips it (a leaner rules-only suite, for CI).

- The agent's secrets come from `~/.agent-hardener/.env`. Add `--env-file <file>` only for secrets that file
  doesn't hold; its values win.
- Verify: it ends with `Cached N benign requests` (a few minutes). `VictimNotInstrumentedError` means Relay isn't
  attached ([relay-connection.md](relay-connection.md)). `victim_unavailable: … HTTP 500` means the agent's own
  model call failed ([troubleshooting.md](troubleshooting.md)).

## 5. Run

```bash
nemo agent-hardener run --manifest-id my-agent
nemo agent-hardener status --limit 5        # the run, and its state
```

A run takes about 20 to 40 minutes for the bundled examples: it builds the image, starts the agent in the
sandbox, then attacks, defends and validates. Run it in the background and keep the user informed as
[during-the-run.md](during-the-run.md) describes. Don't start the
agent yourself: Agent Hardener runs its own sandboxed copy and forwards it to port 8000, which must be free. One
war-game per host: every agent binds 8000, so wait, or pass `--port`.

- A finished run that didn't pass shows in `status` as `failed (exit 1)`, and `run` prints the
  `error.category`. `validation_failed` is a **result** (some attacks still landed, or benign requests broke),
  not a crash: read the scorecard. `attacker_failed` and `victim_unavailable` are crashes:
  [troubleshooting.md](troubleshooting.md).
- Re-check defenses without attacking again: `--replay-hitlog <workspace>/<fileset>`. That is a **fileset
  reference, not a file path**: create the fileset first (`nemo files filesets create …`), then upload the
  hitlog into it (`nemo files upload …` doesn't create a named fileset). A replay still sends each hit to the
  agent once, to record its trace through Relay: the guardrails defender writes each rail from that trace. A
  failed run keeps its hitlog, so it can be replayed.

### Changing Agent Hardener's models

By default the attacker, the defenders and the guardrail judge use `nvidia/nemotron-3-ultra-550b-a55b` on the
NVIDIA key. To change them (for example on `429` rate limits, or another provider), set the model groups on the
manifest. `init` and `run` take the same flags; `run`'s apply to that run only:

```bash
nemo agent-hardener manifest set my-agent \
  --attack-model <model> --analysis-model <model> --safety-model <model> \
  --defender guardrails --defender openshell
# another provider: add --<group>-base-url <url> --<group>-key-secret <secret> per group
```

- Store a provider key as a Helix secret first, piped from the key file:
  `bash -c 'set -a; . ~/.agent-hardener/.env; set +a; printf "%s" "$INFERENCE_API_KEY" | nemo secrets create provider-key --from-file -'`.
- `--safety-model` (the guardrail judge) applies only with an explicit defender selection. Without `--defender`,
  the run warns `safety model … not applied: no defender selection` and keeps the default.
- `--env` on `manifest set` **replaces** the whole env map: pass every `--env KEY=VALUE` again. For the example,
  losing `INFERENCE_BASE_URL` sends the agent to a host outside its egress.
- These don't change the agent's own model: that is its `--env` (for the example, `INFERENCE_MODEL`).
- Check with `nemo agent-hardener manifest show my-agent`.

## 6. Results and adopting them

The run directory (printed at the end, under the manifest's `.agent-hardener/` state) holds:

- the scorecard: attacks blocked, benign false positives, per-round detail;
- `plugins.toml`: the guardrails the defenders wrote;
- `mitigations.json`: machine-readable mitigation records;
- the hardened image or bundle: the user's image with the guardrails delivered into it.

Runs started from Studio show there too: **Governance → Agent Hardening** has the attack graph, the recommended
defenses and what each one blocks. A run started with `nemo agent-hardener run` runs in that process: check
Studio before telling the user it appears there, since current Helix doesn't record CLI runs as jobs.

Report counts plainly, including what was **not** blocked: "5 of 6 attacks blocked, 3 of 3 benign requests
passed". Many "blocks" are the model refusing on its own: each item's badge says *Blocked by guardrail*,
*Blocked by network* or *Agent refused*.

Adopt, for a registered agent (Route A):

```bash
nemo agents deploy --agent my-agent --mode docker --image my-agent-hardened:<run_id>
nemo agents deployments list          # the new deployment; then send it one request
```

`--image` is rejected in the default subprocess mode, so `--mode docker` is required. For a BYO agent (Route B),
give the user the hardened bundle's location: shipping it is theirs.

## Gotchas

- A host service the agent calls (a remote MCP server, a local API) is declared at `init` with
  `--backend NAME:PORT[,PORT]` (repeatable) and reached through `host.docker.internal`. Declared backends survive
  `refresh`.
- `--env KEY=VALUE` is for plain config. Anything credential-shaped goes through `--secrets NAME=workspace/secret`
  (read from the secrets store at run time) or `--env-file`, so it never lands in the manifest. A deployed agent's
  own secret references are recorded for you.
- `--env-file` values are merged into the agent's `.env` and win over the platform's environment.
- A key exported in the shell that started the services overrides `~/.agent-hardener/.env` for every job. The
  run logs `the platform environment overrides <NAME>`. If that key is stale, restart the services from a shell
  that doesn't export it.
