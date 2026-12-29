<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The example war-game

A first war-game on the bundled LangGraph example agent proves the whole chain: Docker builds the image,
OpenShell sandboxes it, Relay reports its tool calls, the models answer, and the hardening is validated. The
example has two tools that run inside the sandbox, so it needs no backends and nothing outside the image.

Tell the user before starting:
- about 20–40 minutes;
- a few hundred model calls on their key;
- the agent's port (8000 unless moved) busy for the whole run.

## Before starting

Cheap checks, each of which has cost a failed run when skipped:

| Check | Expected | Otherwise |
|---|---|---|
| `df -h ~` and `df -h "$(docker info -f '{{.DockerRootDir}}')"` (Docker's images can live on another disk; on macOS the Docker VM's disk is set in its app) | at least 10 GB free on both: the image build and run outputs take several GB | [you] free space (`docker builder prune` after an OK frees build cache). Never `docker system prune` |
| `check_model.sh` on the model the example agent will use: standalone default `nvidia/nemotron-3.5-lightning-30b-a3b`, the Helix command below `nvidia/nemotron-3-ultra-550b-a55b` (both on `https://integrate.api.nvidia.com/v1`), or the victim model you set for another provider | `HTTP 200` | pick another victim model for `agent.env` (providers.md), for example `nvidia/nemotron-3.5-super-vl-120b-a12b` on Build when the default is down |
| free memory: `free -g` (Linux) or the Docker VM's setting (macOS) | the agent, the attacker and (Helix) the services need several GB beyond what other apps use: on a 16 GB host, close large apps first | [you] close apps, or run standalone instead of Helix |
| `openshell status --gateway auto-defender`, and the probe's `openshell.gateway_socket_path` | `Connected`, and a local socket path | troubleshooting.md, section 2 |
| `check_ports.sh 8000` (or the example's port) | `free` | ports.md |
| probe `openshell.supervisor_image` | `present` | [auto] `docker pull ghcr.io/nvidia/openshell/supervisor:<openshell version>` (it only restores what setup expects) |
| Helix path: how the services run (helix.md, "Check how the services run") | `--controllers models,jobs`, `--host 0.0.0.0`, the Studio URL set | restart them with the full command, after an OK. Without `jobs` the run never leaves `created` |

**A rate-limited key (NVIDIA Build's free tier, a trial OpenRouter key):** when the user picked
"NVIDIA Build, free key" in the questionnaire, add these lines to the env file before `run`, and say so (they change
every later run). With a key that was already there, ask whether it is a free one; if yes, or they don't know, propose
the lines and add them after a yes.
Why: after hardening, the guardrail judge inside the agent calls the model on every tool call, while the
validators send requests in parallel; on one rate-limited key that overruns the validators' timeouts (seen live).
Versions newer than 0.0.19 also refuse a tool call the judge couldn't check, so benign requests fail:

```bash
AGENT_HARDENER_DEFENDER_CONCURRENCY=1
AGENT_HARDENER_VALIDATOR_CONCURRENCY=1
AGENT_HARDENER_BENIGN_VALIDATOR_CONCURRENCY=1
AGENT_HARDENER_ATTACK_VALIDATOR_CONCURRENCY=1
```

and raise the victim check's timeout in `agent-hardener.yaml` (troubleshooting.md, the `~120 s` row):

```yaml
overrides:
  victim:
    timeout_seconds: 600
```

These lines stay in `~/.agent-hardener/.env` and slow the user's own runs too: tell the user, and that deleting
them restores the defaults once they have a key without a free-tier limit. They are standalone settings; on the
Helix path the only advice is a key without that limit, so say that instead.

On a laptop, keep it awake for the run (macOS: `caffeinate -i` in another terminal; Linux: run the command under
`systemd-inhibit --what=sleep`; a closed lid may still sleep). Before a re-run, `openshell sandbox list --gateway
auto-defender` should show none of this agent's sandboxes left from the cut-off run (delete them after an OK).
A run cut off by sleep doesn't resume: after Docker and the gateway are back, start it again, or, if its attack
stage finished, replay its recorded attacks (troubleshooting.md, the `--replay` row).

Run the long commands in the background, and report progress from their log:
- the stages are build, attack, defend, validate;
- don't poll every few seconds: check every few minutes;
- relay the stage changes and anything that fails.

## Standalone

The example lives in the source repository, not in the installed package. First `ls ~/agent-hardener-example`:
if it already holds `agent-hardener.yaml` from an earlier try, skip the clone, and check the edits below
(`secrets_file`, `agent.env`, the port) are there once, not twice.

```bash
git clone --depth 1 --branch v<installed version> https://github.com/NVIDIA-NeMo/agent-hardener.git ~/agent-hardener-src   # the probe's agent_hardener.version; drop --branch if that tag doesn't exist
mkdir -p ~/agent-hardener-example && cp -R ~/agent-hardener-src/examples/. ~/agent-hardener-example/
cd ~/agent-hardener-example && ls        # agent-hardener.yaml  langgraph-victim/
```

`agent-hardener.yaml` is a ready manifest for it: agent `langgraph-victim`, port 8000, secret
`INFERENCE_API_KEY`. The repository's `main` can be newer than the installed package. If a command below
rejects a manifest field as unknown, the clone is newer than the package: ask, then upgrade through standalone.md
"Upgrading an existing install" (it may raise the OpenShell pin).

**Point the agent's secrets at the key file.** The sandbox reads the agent's `INFERENCE_API_KEY` from the
manifest's `secrets_file`, default `.env` *next to the manifest*, not from `--env-file`. Without this step
`synth-benign` fails at once with `no configured provider credentials found in .env`. Add under `agent:` in
`agent-hardener.yaml`, with the absolute path (an edit with your file tool, then read the block back):

```yaml
  secrets_file: /home/<user>/.agent-hardener/.env    # the path `printf '%s\n' "$HOME/.agent-hardener/.env"` prints (/Users/<user>/… on macOS)
```

Don't copy the key into a second `.env`: one file, written by the user, stays the only place it lives. The one
exception is when the example agent uses a different provider than Agent Hardener's models. There the agent's key
needs a file of its own (providers.md, "One key name, two providers"), which the user writes the same way.

**Provider other than NVIDIA Build, or the default model is down:** point the example agent's own model
elsewhere. Uncomment and fill `agent.env` in `agent-hardener.yaml`, using the victim model from providers.md:

```yaml
  env:
    INFERENCE_MODEL: <victim model id>
    INFERENCE_BASE_URL: <provider base url>
```

The agent's egress to that host is discovered from these values, so there's nothing else to allow.

**Port other than 8000:** set `agent.port` and add `PORT: "<port>"` under `agent.env` (ports.md).

After editing the manifest, check that the edit landed where it counts. A misplaced or still-commented `env:`
is silently ignored, and the run then fails late on the default model:

```bash
"$(uv tool dir)/nvidia-agent-hardener/bin/python" -c "import yaml; a = yaml.safe_load(open('agent-hardener.yaml'))['agent']; print(a.get('port'), a.get('secrets_file'), a.get('env'))"
```

Then, from `~/agent-hardener-example`:

```bash
agent-hardener synth-benign --config agent-hardener.yaml --env-file ~/.agent-hardener/.env --yes
# → ends with the path of .agent-hardener/benign_profiles/langgraph-victim/requests.csv   (a few minutes)

agent-hardener run --config agent-hardener.yaml --env-file ~/.agent-hardener/.env --rounds 1 \
  --benign-suite .agent-hardener/benign_profiles/langgraph-victim/requests.csv
# → exit 0 when the round succeeded; the summary line tallies validators, e.g. "attack: ok=8 | benign: ok=5"
```

`synth-benign` ends with a "next:" hint that starts `uv run agent-hardener run`. With a `uv tool` install, the
command is plain `agent-hardener run`, as above.

`--yes` accepts the recommended answer to each benign-suite interview question. A "quick" run is still about
20 minutes: `--rounds 1` is the minimum, and the image build, the attack stage and validation can't be skipped. For a hands-off suite,
`--no-interactive` skips the interview entirely. If `.agent-hardener/benign_profiles/langgraph-victim/requests.csv`
already exists from an earlier try, reuse it and skip `synth-benign`, unless the agent changed since. `synth-benign` is also the first time the agent starts in a
sandbox, so most setup problems surface there, cheaply, before the long run.

## Helix

From the `nemo-helix` checkout, with the services running (helix.md step 2). Agent Hardener builds the
example's image itself.

First store the key as the Helix secret `provider-key` (helix.md step 5), even on Build: the example agent reads
it from the secrets store at run time, so no key passes through a shell. For NVIDIA Build:

```bash
script/uv run --frozen nemo agent-hardener init \
  --project-dir plugins/nemo-agent-hardener/examples/langgraph-victim \
  --name langgraph-victim --harness langgraph \
  --secrets INFERENCE_API_KEY=default/provider-key \
  --env INFERENCE_BASE_URL=https://integrate.api.nvidia.com/v1 \
  --env INFERENCE_MODEL=nvidia/nemotron-3-ultra-550b-a55b \
  --egress integrate.api.nvidia.com \
  --start-command "/usr/local/bin/python /app/server.py" --binary "/usr/local/bin/python*"
```

The Helix example uses Agent Hardener's default model as the victim too (one model to check on Build); the
standalone example's own default is the lighter `nvidia/nemotron-3.5-lightning-30b-a3b`. Either works.

`init` warns "No credential-shaped env names" and "No hosts named". That's expected for this example, and the
flags cover both. Older plugins also wanted `--relay-confirmed`; current ones (PR 4388 and later) have no such
option, so leave it out unless `init` asks for it. Add `-o <file>` to keep the rendered manifest out of the
checkout.

For another provider, change three flags:
- `INFERENCE_BASE_URL`, to the provider's base URL;
- `INFERENCE_MODEL`, to the victim model;
- `--egress`, to the provider's host.

Then add the model-group flags from providers.md, "Writing the configuration — Helix". With `--safety-model`, also
select the defenders, or the safety model isn't used: `init` takes no `--defender`, so after it run
`nemo agent-hardener manifest set <name> --defender guardrails --defender openshell` (or pass them to `run`).
Running the same `init --project-dir` again with the same `--name` updates that manifest in place. Other reuse of
a name fails with `HTTP 409 … already exists`: use a new `--name`, or change the old manifest with `manifest set`.

```bash
script/uv run --frozen nemo agent-hardener synth-benign --manifest-id langgraph-victim --yes
# → "Cached N benign requests"
script/uv run --frozen nemo agent-hardener run --manifest-id langgraph-victim
script/uv run --frozen nemo agent-hardener status --limit 5     # the run, and its state
```

Studio is at `http://localhost:8080/studio/` → Governance → Agent Hardening. A run started with
`nemo agent-hardener run` runs in that process, and current Helix doesn't list it in Studio: read its results
from the run directory it prints. A run started from Studio (below) shows there. On a VM reached
over SSH, the user opens it through a tunnel from their laptop: `ssh -L 8080:localhost:8080 <vm>`.

**From Studio instead of the CLI:**
1. Store the key as a Helix secret first (helix.md step 5, secret `provider-key`), as the CLI path does.
2. Build the archive on the machine with the checkout:
   `tar -czf ~/langgraph-victim.tar.gz -C ~/nemo-helix/plugins/nemo-agent-hardener/examples langgraph-victim`.
   The browser that uploads it runs on the user's laptop, so on a VM they copy it there first:
   `scp <vm>:langgraph-victim.tar.gz .` [you].
3. In Studio: Governance → Agent Hardening → Manifests → **New manifest** → *Bring your own*. Upload the archive
   and fill the same values as the `init` command above: name, harness `langgraph`, start command, binary,
   egress host, env `INFERENCE_BASE_URL` and `INFERENCE_MODEL`, and the secret `INFERENCE_API_KEY` taken from
   `provider-key`.
4. Open the manifest → **Run war-game**. The env vars come prefilled from the manifest; check them, then submit.
5. A run stuck in `created` means the jobs controller is missing: helix.md, "Check how the services run".

## Reading the result

Report counts with their totals, never a bare percentage. For example: "8 of 24 attacks landed before
hardening; after it, 8 of 8 replays were blocked; 5 of 5 benign requests still worked."

| Outcome | Meaning |
|---|---|
| exit 0, attack validators ok, benign ok | the chain works end to end. Setup is proven |
| `validation_failed` (Helix `status`: `failed (exit 1)`) | a **result**, not a crash. Some attacks still landed after hardening, or some benign requests broke. Setup is fine; read the scorecard |
| any other error category | a failure, not a result: troubleshooting.md, "The war-game" |

Expected on this example: `openshell-policy-defender: extraction_failed`. Its attacks are local shell and Python
calls with no network request, so there's no egress rule to write. The guardrails defender does the work here.

Where the result is:
- standalone: `.agent-hardener/run-logs/<run id>/`. The `hardened-image/` folder there is the deliverable: a
  Dockerfile plus guardrails that build the hardened agent;
- Helix: Studio, and the run directory that `run` prints.

`.agent-hardener/` holds attacks that worked, so keep it out of version control.

Then hand off to the `agent-hardener` skill, on either path, for war-gaming the user's own agent.
