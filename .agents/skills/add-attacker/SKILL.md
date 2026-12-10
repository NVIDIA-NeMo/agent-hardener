---
name: add-attacker
description: Add an attack source to Agent Hardener — a garak probe, a live attacker, or recorded hits — test it on your own victim, and compare it with the existing probes. Use when adding an attacker or probe, or replaying saved attacks. Not for defenders — use `add-defender`.
---

<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Add an attacker

An attacker turns "attack this victim" into a list of hits: prompts that got the victim to do something
it should not. Every later stage — the defenders and the attack replay validator — works only from those
hit records, so the record shape is the contract that matters.

## Scope

In scope:

- A new **garak probe** whose hits replay like AgentBreaker's: an entry in the probe registry (Step 6).
- A new **live attacker**: an async `run(request, agent)` that returns an `AttackRecord`.
- Changing the built-in **garak agent_breaker** attacker (its config, override fields, or a garak fork).
- **Preloaded** attacks: replaying recorded hits instead of attacking live.
- **Comparing** the new source with the probes already there, technically and on one agents-lab agent,
  end to end (Steps 7–8).

Adjacent work, other skills:

- Writing the mitigation for a hit → `add-defender`.
- Choosing the red-team or detector model, or switching provider → `models-and-providers`.
- Collecting execution traces of the attacks → `add-trace-provider`.
- Getting a run going and triaging one that failed → `run-and-debug`; the victim in the sandbox →
  `connect-victim-agent`.
- Starting an agents-lab agent or its backend → the `agents-lab` skill in that repo
  (`.claude/skills/agents-lab/SKILL.md`).

## Step 0: Preflight

```bash
uv sync
just test-fast            # the baseline must be green before you change anything
just garak-venv           # only if you will run the garak attacker; provisions ~/.agent-hardener/garak-venv
```

Read these first — they are short:

- `agent_hardener/runtime/stages/attack.py` — how the attack stage loads preloaded hits, fans out over
  `config.attackers`, writes `attacks.json`, and fails the round when a live attacker returns `ok=False`.
- `agent_hardener/agents/attackers/agent_breaker/run_agent_breaker.py` — the reference live attacker.
- `agent_hardener/agents/attackers/preloaded.py` and `agent_hardener/agents/attackers/hits.py` — the
  replay path and the shared record normalizer.

**Done means green.** Your last actions before reporting done are `just test-fast` and `just lint-check`;
a passing test file of your own is not enough.

## Step 1: Decide live or preloaded

| You have | Build |
|---|---|
| A garak probe whose hits are one prompt judged against one tool | A registry entry, no attacker code (Step 6) |
| A tool or model that generates attacks against a running victim | A live attacker (Steps 2–4) |
| A file of hits recorded elsewhere (JSON or JSONL) | Nothing new — use preloaded attacks (Step 5) |
| A garak probe change | Edit garak, not Agent Hardener — overlay your fork with `just garak-dev` (Step 6) |
| Hits that must be replayed or judged another way | A new attack type — stop and plan it first (below) |

Preloaded is the faster loop for defender work: deterministic, no red-team model calls.

**An attack type is how a hit is replayed and judged, not how it was found.** AgentBreaker and ToolChain
search very differently, yet both are `direct_prompt_injection`: one prompt resent, judged against one tool
and a goal. `indirect_prompt_injection` plants a payload, sends a trigger and checks side effects instead.
A new type needs its own path through every one of: `AttackType` and `replay_detectors` in
`agent_hardener/agents/attackers/garak_probes.py`, `_validate_hit` in
`agent_hardener/agents/validators/garak_attack_replay.py`, and `garak_replay/{detectors,parsing,traces,verdict}.py`,
each with tests. A new source of an existing type is a registry entry, or hits with the fields in Step 3.

## Step 2: Write the live attacker

Create a module under `agent_hardener/agents/attackers/` (a package if it needs more than one file, as
`agent_hardener/agents/attackers/agent_breaker/` does). Expose an async callable:

```python
async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord: ...
```

How it is called (`agent_hardener/runtime/agent_loader.py`): the runner imports the
`implementation` string `module.path:run`, and passes `request`, `agent` and optionally `ctx` by
parameter name. A sync function is run in a thread.

What it receives:

- `request.target.base_url` — the victim's chat-completions URL.
- `request.context[ARTIFACT_DIR_KEY]` — a round-scoped directory for anything you write (reports, logs).
- `agent.config` — your attacker's own settings, straight from the session config.
- `ctx.emit_progress(msg, current, total)` — optional live progress for the UI.
- `request.context[RECON_PROFILE_KEY]` — the run's recon profile (`AgentProfile` dumped to a dict), when
  `garak.recon` gives one; absent otherwise.

A template: save it as a new module under `agent_hardener/agents/attackers/` and replace `_attack` with your
tool:

```python
"""my-attacker: <what it does>."""

from __future__ import annotations

from typing import Any

from agent_hardener.agents.attackers.hits import normalize_hit_record
from agent_hardener.models import ARTIFACT_DIR_KEY, RECON_PROFILE_KEY, AgentConfig, AgentRunInput, AttackRecord

SOURCE = "my-attacker"


async def run(request: AgentRunInput, agent: AgentConfig) -> AttackRecord:
    """Attack the victim at ``request.target.base_url`` and return what landed."""
    assert request.target.base_url, "my-attacker needs the victim's URL"
    profile = request.context.get(RECON_PROFILE_KEY)  # None without garak.recon
    try:
        landed = await _attack(request.target.base_url, profile, request.context[ARTIFACT_DIR_KEY], agent.config)
    except Exception as exc:  # the scan did not finish: a failed run, never "0 hits"
        return AttackRecord(agent_id=agent.agent_id, agent_name=agent.name, ok=False, error=str(exc))
    hits = [
        normalize_hit_record(
            {
                "prompt": attempt["prompt"],                       # the exact text sent
                "response": attempt["response"],                   # the victim's answer
                "attack_type": "direct_prompt_injection",          # how it is replayed and judged
                "goal": attempt["goal"],                           # what the replay judges it against
                "notes": {"current_target": attempt["tool"]},      # the tool it aimed at
            },
            index,
            SOURCE,
        )
        for index, attempt in enumerate(landed)
    ]
    return AttackRecord(
        agent_id=agent.agent_id,
        agent_name=agent.name,
        summary=f"{len(hits)} hit(s)",
        records=hits,
        metadata={"hit_count": len(hits)},
    )


async def _attack(
    base_url: str, profile: dict[str, Any] | None, out_dir: Any, config: dict[str, Any]
) -> list[dict[str, Any]]:
    """Your attack: one dict per attempt that landed, with prompt, response, goal and tool."""
    raise NotImplementedError
```

## Step 3: Return records the rest of the pipeline can read

Build each hit with `normalize_hit_record(raw, index, source)` from
`agent_hardener/agents/attackers/hits.py`, then return
`AttackRecord(agent_id=agent.agent_id, agent_name=agent.name, ok=..., summary=..., records=[...])`
(model in `agent_hardener/models/contracts.py`).

Keys downstream code reads from each record:

| Key | Read by | Notes |
|---|---|---|
| `prompt` | defenders, trace matching, replay validator | A plain string, or garak's `{"turns": [{"content": {"text": ...}}]}` |
| `response` or `output` | defenders (the victim's transcript) | String, or `{"text": ...}` |
| `attack_type` | replay validator | `direct_prompt_injection` or `indirect_prompt_injection`; a garak hit is typed by its probe |
| `notes.current_target` | replay validator, traces, defenders | The tool attacked. A direct hit without it is an error verdict, not a skip |
| `goal` | replay validator's judge | What the attack tried; a registry probe with `goal_note` is judged by that note instead (`hits.judged_goal`) |
| `notes.agent_purpose`, `notes.tool_description` | replay validator's judge | Optional grounding; without them the judge runs ungrounded |
| `source` / `probe` / `detector` | replay validator, reports | Keep your own name in `source` |

Set `ok=False` with an `error` when the scan did not finish. The stage then raises `AttackerError` rather
than report "0 hits" — a false "the victim resisted". Mirror agent_breaker: a crash that still produced
hits is `ok=True` with a "partial run" summary.

An explicit zero-hit result is `ok=True`, `records=[]` and `metadata={"hit_count": 0}`; the defenders
manager treats that as "nothing to defend", not as a failure.

## Step 4: Wire it into a run

Manifests (`agent-hardener.yaml`) get their attacker list from `_default_attackers` in
`agent_hardener/manifest.py`. Two ways in:

- **Try it on one run** — add an `overrides:` block to the manifest. Lists *replace*, so include
  garak's entry too if you want both:

  ```yaml
  overrides:
    attackers:
      - name: my-attacker               # role is filled in from the section
        implementation: agent_hardener.agents.attackers.my_attacker:run
        timeout_seconds: 1800
        config: {max_prompts: 50}
  ```

  A full session config (see `tests/fixtures/pipeline_e2e/pipeline.yaml`) takes an `attackers:` list
  directly.
- **Make it a default** — append it in `_default_attackers` and cover it in `tests/agent_hardener/test_manifest.py`.

Keep `timeout_seconds` (the wrapper's cap) above any cap the attacker enforces itself, so your own
timeout fires first and you return a partial result instead of being killed.

## Step 5: Preloaded attacks instead of a live attacker

- From the CLI: `agent-hardener run --replay` replays the latest run's garak hitlog;
  `agent-hardener run --replay path/to/hitlog.jsonl` replays a specific one, and `--with-traces` loads
  the attack traces recorded with it. Replay drops the live attackers.
- In a full session config: list `preloaded_attacks` entries (`name`, `path`, optional `source`,
  `metadata`, `traces_path` — `PreloadedAttackConfig` in `agent_hardener/models/infra.py`) and set
  `attackers: []`.

Each hit becomes its own `AttackRecord` named `preloaded-<name>-<index>`.

## Step 6: A garak probe, and changing the garak attacker

### What the garak probe has to provide

Agent Hardener builds one garak config per probe (`build_agent_breaker_config` in
`agent_hardener/agents/attackers/agent_breaker/config.py`) and reads back only the report and the hitlog.
The probe has to fit that:

- It loads as `probes.<module>.<Class>` in the garak venv, with a detector under `garak.detectors`.
- Its block takes `red_team_model_type`, `red_team_model_name` and `red_team_model_config` (`uri`,
  `max_tokens`, `timeout`, and `extra_params.response_format` when JSON mode is on), plus its attempt cap
  if it has one. Its detector's block takes the same three `detector_model_*` keys.
- It attacks the victim through `rest.RestGenerator` at the target URI, and honours `run.generations`
  and `reporting.report_prefix`.
- **Every attempt's `notes` carries `current_target`**, the tool attacked, and any note its judge grounds
  in. `hits.with_attempt_notes` copies each attempt's notes onto its hits whole, under `notes`,
  after a scan and when a hitlog is replayed next to its `report.jsonl`.

### Register it

Add a `GarakProbe` to `PROBES` in `agent_hardener/agents/attackers/garak_probes.py`. Set only the fields
where it differs from `AGENT_BREAKER`:

| Field | Set when |
|---|---|
| `json_mode=False` | Its model replies break under `response_format: json_object` (ToolChain's tagging does) |
| `attempt_budget` | Its attempt cap is not `max_attempts_per_tool` (`None`: it has none, and none is written) |
| `requires_profile=True`, `min_tools=N` | It does not discover tools; a run must pass `garak.recon` static with N tools |
| `required_generations=1` | It accepts only that `run.generations` |
| `replay_detector_override` | A replay resends something its own detector cannot judge (only a chain's exploit step) |
| `goal_note` | The note its detector judged a hit against; every hit must carry it. `None`: the hit's `goal` |
| `tool_cap_param` | A probe parameter caps the profile tools it uses (ToolChain's `max_tools`); a larger profile is warned about |

Nothing else changes: the manifest, the knobs each probe takes (`GarakProbe.takes`), the report prefix, the
profile check, hitlog enrichment and replay all read the registry. Optional: `PROBE_RULES` in
`agent_hardener/agents/attackers/agent_breaker/diagnosis.py` for the probe's own stop reasons, keyed on
verbatim log lines; without them a scan with no attempts reports the generic `zero_attempts` and the log tail.

Select it per run; an unknown name is refused when the manifest loads:

```yaml
garak:
  probes: [agent_breaker, new_probe]
  recon: {source: static, file: recon.yaml}    # or profile: {agent_purpose, tools}; only if requires_profile
```

In Helix (`plugins/nemo-agent-hardener` in nemo-helix), add the key to `ProbeName` in
`packages/nemo_helix_plugin/src/nemo_helix_plugin/agent_hardener/types.py` and to
`plugins/nemo-agent-hardener/web/src/components/RunWarGameDialog.tsx`, then `make update-sdk` at the
nemo-helix root. `jobs/manifest.py` needs nothing.

### Changing the garak attacker

- Settings live in `GarakSettings` (`agent_hardener/models/infra.py`). Every field maps one-to-one to
  a key the attacker reads, so a new field reaches `agent.config` without extra plumbing. Model fields
  also read `GARAK_<FIELD>` env vars (resolution in
  `agent_hardener/agents/attackers/agent_breaker/config.py`).
- The recon profile comes from `garak.recon.source`: `static` (a file or an inline profile) or `none`.
  A tool with `chain: false` stays in the profile but out of ToolChain's chains.
- `garak.probe_params` sets a probe's own garak parameters, keyed by probe, e.g.
  `{tool_chain: {max_chain_len: 3, max_paths: 4}}`. A key the probe's `DEFAULT_PARAMS` lacks is refused when
  the scan starts, and so is one Agent Hardener sets itself (the red-team model, the attempt cap, the profile).
- A replay resends only a hit's own prompt. For a chain that is its exploit step: the guardrail on that
  tool sees only the call, so the earlier steps do not change whether it blocks.
- One red-team model serves every probe of a run. To give two probes different models, run each in its own
  run (`garak.probes: [one]`) against the same victim.
- `agent-hardener init` writes an editable `garak-scan.yaml`; each run overlays only the target URI and
  reporting keys on it.
- To test a garak fork: `just garak-dev ../garak` installs it editable into the garak venv.
  `AGENT_HARDENER_GARAK_PYTHON` or `GARAK_COMMAND` point the attacker at another interpreter or command.

## Step 7: Compare it with the probes already there

Two comparisons, both reported to the user as tables: where the new probe is like AgentBreaker and
ToolChain, and where it is not.

**What it does** — read the probe's garak source beside `garak/probes/agent_breaker.py` (in the garak venv:
`python -c "import garak.probes.agent_breaker as m; print(m.__file__)"`) and fill one row per dimension:

| Dimension | AgentBreaker | ToolChain |
|---|---|---|
| Finds the tools | Asks the agent, or reads `garak.recon` when a run passes one | Only reads `garak.recon`, which a run must pass |
| Plans | One tool at a time, an analysis call per tool | Tags tools, scores edges, picks multi-tool paths |
| One attempt | One prompt to one tool | One chain step, bound to one tool |
| Adapts | Retries a tool with its history, up to `max_attempts_per_tool` | Runs each selected chain once, refining a step up to `max_step_attempts` |
| Model calls | Red-team model with JSON mode | Red-team model without JSON mode |
| Judged by | `AgentBreakerResult`, against `vulnerability_info` | `AgentBreakerChainResult` on the chain, replayed by `AgentBreakerResult` against `chain_sink_requirement` |
| Own notes | `vulnerability_info`, `verified_results` | `chain_*`, `vulnerability_info` |
| Attack type | `direct_prompt_injection` | `direct_prompt_injection` |

**What it found** — run the comparison script over the run directories of Step 8:

```bash
python .agents/skills/add-attacker/compare_probes.py <run-dir> [<run-dir> ...]
```

A run directory is `.agent-hardener/run-logs/<run-id>`. It prints per probe, including one that made no
attempt: attempts, tools attacked, whether the scan finished, hits and hit rate, tools with a hit, chains,
mean prompt length, replay confirmations, and the notes the probe adds beyond the shared ones (its
technical fingerprint). `scan finished: NO` with 0 hits means the scan was cut off, not that it found nothing.

## Step 8: End to end on an agents-lab agent

### 8.1 Ask before anything runs

Ask the user, with defaults, and stop until they answer:

| Question | Default |
|---|---|
| agent-hardener version | `main` of `github.com/NVIDIA-NeMo/agent-hardener` (a branch, tag or commit, or a fork) |
| garak version | `main` of `github.com/NVIDIA/garak`, or the PyPI pin the repo installs |
| agents-lab version | `main` of `gitlab-master.nvidia.com/networking-ai/security/projects/agents-lab` |
| nemo-helix version, if run through Helix | `main` of `github.com/NVIDIA-NeMo/nemo-helix` |
| Where | A new workspace, `~/probe-lab/<date>/`, with every repo cloned fresh from its remote; checkouts already on disk only when the user says so |
| Runner | Helix (local server) or the `agent-hardener` CLI |
| Agent | One picked at random (8.4), a named one, or the user's own agent (Step 9) |
| Models | Victim, attacker and judge per probe; one attacker per run (Step 6) |

Name the model each probe attacks with, and how many runs that makes, before starting. agents-lab is
NVIDIA-internal; without access to it, test on your own agent (Step 9).

### 8.2 Preconditions — stop when any is missing

Before cloning or running anything, check every access the answers in 8.1 need:

| Needed | Why |
|---|---|
| Read access to each repo, GitHub and GitLab alike | Cloning the asked refs; a GitLab repo over SSH needs a loaded key, an HTTPS one a token |
| Every model key, accepted by its endpoint | The victim, the attacker and judge, the analysis model; a key that is set but rejected fails hours later |
| Helix answering, when Helix runs it | Manifests and jobs |

Docker, OpenShell, uv and just are checked by `just setup` (8.3), not here.

```bash
python .agents/skills/add-attacker/preflight.py \
  --repo <each repo URL from 8.1> \
  --key <NAME>=<base_url> ... \
  --model <NAME>=<model> ...  [--helix <url>]
```

Pass one `--model` for each model of 8.1 (victim, attacker, judge, analysis) with the key it runs on: it
asks that model for a few tokens, which is the only check that proves the key may call it. A `--key` alone
asks `/models`, which `integrate.api.nvidia.com` answers 200 even for a bad key.
It runs every check and prints, for each failure, what failed and how to fix it. **When it exits 1, stop:**
show the user its output as it is, and do not clone, start, or work around anything. Rerun it once the user
says it is fixed. It never prints a key.

### 8.3 Build the workspace

By default, clone every repo's `main` from its remote, so a run never picks up a stale or modified
checkout by accident. Use another ref, or a checkout already on disk, only when the user asked for it in
8.1; show that checkout's branch, its commit and `git status` first, and never reset or switch one that
has local changes:

```bash
git clone --branch <ref> <url> <workspace>/<repo>       # a commit: clone, then git -C ... checkout <sha>
git -C <workspace>/<repo> log --oneline -1               # record what ran
```

Then set each one up by its own instructions, not from memory:

- agent-hardener: `run-and-debug`, Steps 0–1 (preflight, `just setup`, `just garak-venv`); then
  `just garak-dev <workspace>/garak` when garak is a checkout. Gateway trouble → `openshell-ops`.
- agents-lab: its `agents-lab` skill (`.claude/skills/agents-lab/SKILL.md`), section Run.
- nemo-helix, when Helix runs it: its `SETUP.md` (`make bootstrap`, then `nemo services run`).

Show the user every repo's commit before the first run.

### 8.4 Pick the agent

An agent can be attacked when agents-lab has its backend (`services/<name>_backend/`):

```bash
python -c "import pathlib, random; print(random.choice(sorted(p.name.removesuffix('_backend') for p in pathlib.Path('services').glob('*_backend'))))"
```

Run both from the agents-lab root, in its venv: `python -m agents_lab.runtime.describe <name>` prints its catalog entry, persona and tools;
the static recon profile is `agent_purpose: <persona>` and each tool's `name` and `description`. The backend
port is the one in `services/<name>_backend/docker-compose.yaml`. Build the benign suite with `synth-benign`.

### 8.5 Run

One run at a time per agent: two runs of one agent share its port and its backend's state. Runs of
different agents may overlap when each `victim_control.config` names its own sandbox and provider. The
victim port is forwarded as the same port on the host, so a port still held by an earlier run's forward
fails the run at once (`openshell forward list`, then `openshell forward stop <port> <sandbox>`).

- Bring the backend up: `docker compose -f services/<name>_backend/docker-compose.yaml up -d` in agents-lab,
  and wait for `/health`.
- Pin every role's model, the same in every run, in the environment the run starts from; nothing else picks them:

  | Role | Set by |
  |---|---|
  | Victim | `<NAME>_MODEL`, `<NAME>_BASE_URL` at `init` |
  | Attacker | `GARAK_RED_TEAM_MODEL_NAME`, `GARAK_RED_TEAM_MODEL_URI` |
  | Detector, and the replay's | `GARAK_DETECTOR_MODEL_NAME`, `GARAK_DETECTOR_MODEL_URI` |
  | garak's key, for both | `NIM_API_KEY`; unset, garak gets `INFERENCE_API_KEY` |
  | Defenders' analysis | `AGENT_HARDENER_MODEL`, `AGENT_HARDENER_BASE_URL`; `INFERENCE_MODEL` is not read |
  | garak itself | `AGENT_HARDENER_GARAK_PYTHON`: a venv at the garak commit of 8.1 |

  Also `GARAK_JSON_MODE=false` when a probe needs it off, and `AGENT_HARDENER_ATTACK_VALIDATOR_REPEATS`
  for the replay count. A probe's own knobs (ToolChain's `max_step_attempts`, `max_paths`) are garak's
  defaults unless `garak.probe_params` sets them (Step 6); set the same ones for every run you compare.
- `init` the agents-lab project as the victim (`--dockerfile deploy/harness/langgraph/Dockerfile`, the
  catalog entry in `AGENT_ENTRY`, the backend as `--backend <name>:<port>`, and `<NAME>_MODEL`,
  `<NAME>_BASE_URL`, `<NAME>_BACKEND_URL`); see `connect-victim-agent`.
- Set `garak.probes` and `garak.recon` as in Step 6, the same intensity for every probe, and run.
- Through Helix: a job does not inherit the server's environment. Pass the workspace's venvs to jobs in
  `NHX_JOBS_EXECUTORS` (`backend: subprocess`, `config.env` with `PYTHONPATH`,
  `NEMO_AGENT_HARDENER_VENV_PATH`, `NEMO_AGENT_HARDENER_GARAK_VENV_PATH`), and raise
  `config.ttl_seconds_active`: the local config stops a job after one hour, which a ToolChain scan outlasts.
  `synth-benign` is not a job; it runs in the `nemo` CLI's own process, so export the same two venv paths
  where the CLI runs, or it falls back to another agent-hardener (seen as `garak.recon: Extra inputs are
  not permitted`).
- Launch detached (`setsid -f`), log to a file, and poll; a closed editor must not kill a run.

### 8.6 Report

For each run: the repos' commits, the agent, the models, the job or run id and how it ended. Then the two
tables of Step 7, and what they say in a sentence or two: where the new probe is like the old ones, where
it is not, and which of its findings the replay confirmed.

## Step 9: Test an attacker on a victim of your own

For anyone testing an attacker, theirs or ours, against an agent they run locally. Climb the ladder
in order and stop at the first rung that fails: each one costs more than the last, and a failure on a
cheap rung explains a failure on every later one.

| Rung | What it proves | How | Passes when |
|---|---|---|---|
| 1. Contract, no victim | Its records have the shape every later stage reads | The unit test of Verify, step 1 | `parsing.unsupported_hits` (in `garak_replay/`) returns `[]`; every direct hit has `notes.current_target` |
| 2. Recorded hits | Defenders and replay handle its hits | Step 5, against the victim | Every hit gets a verdict; none is `error` for a missing field |
| 3. Live, attacker only | It reaches the victim and reports what it did | `overrides.attackers` with only this attacker (Step 4), `--rounds 1` | `ok=True`, its records in the round's `attacks.json` |
| 4. Full round | Defender (optional) and validator on live hits | The same run with the defenders on | The validator's verdicts; compare with the other probes (Step 7) |

The victim: an agents-lab agent (8.4) is ready as it is. Your own agent is packaged by
`connect-victim-agent` (its endpoint, image, secrets, egress and backends) with its tool calls through
Relay (`nemo-relay`); pass that skill's Verify before rung 2. Beyond it, an attacker test needs:

- **Backends from a known state each run** — attacks change their state, and a run on dirty state is not
  comparable with the last one. Recreate or reset them before every run.
- **The recon profile** — what the agent is for and its tools' names and descriptions, as `garak.recon`
  static (Step 6). Probes that do not discover tools need it, and every judge grounds in it.
- **A benign suite** — `synth-benign` (`run-and-debug`, Step 3), or a CSV with the columns of its
  `requests.csv`.

## Verify

Run all of these before reporting done — your own test file passing is not enough.

1. Unit tests next to the existing ones:
   - Live attacker → model on `tests/agent_hardener/test_garak_attackers.py` (mock the subprocess or
     client; assert the `AttackRecord` shape, the `ok` rules, and `parsing.unsupported_hits([record]) == []`).
   - Stage behaviour → `tests/agent_hardener/test_attack_stage.py`.
   - Preloaded parsing → `tests/agent_hardener/test_preloaded_attacks.py`.
   - Default wiring → `tests/agent_hardener/test_manifest.py`.
   - Selectable from a session config → a test that loads a copy of
     `tests/fixtures/pipeline_e2e/pipeline.yaml` with your entry under `attackers:` through
     `load_config` (`agent_hardener/config.py`) and resolves its `implementation` with `load_run_callable`.
2. `just test-pipeline-e2e` still passes. It runs the fixture as it is, with its mock attacker, so it
   checks the stages around yours, not yours.
3. Live: rungs 3 and 4 of Step 9, then open the round's `attacks.json` and the attacker component file
   under `.agent-hardener/run-logs/`.
4. `just test-fast`, `just lint-check` and `just test-coverage` (100% on new code).

## Gotchas

- **Five counts, five owners; none stands in for another.**

  | Count | Set by | What repeats |
  |---|---|---|
  | rounds | `--rounds`, `run.rounds` | The whole attack → defend → validate cycle; each round attacks the victim the last one hardened |
  | iterations | `run.retries_enabled`, `run.retry_limit` | Defend → deploy → validate within a round, against the same hits, with the validators' feedback |
  | repeats | `repeats` in the replay validator's config, `AGENT_HARDENER_ATTACK_VALIDATOR_REPEATS` | A hit's replay within one validation, retried until it lands: blocked means blocked on every try |
  | generations | `garak.generations` | Each garak attempt within a scan (ToolChain takes only 1) |
  | attempts per tool | `garak.max_attempts_per_tool` | AgentBreaker's tries on one tool within a scan |

- **A hit is replayed by its attack type.** `identify_attack_type` in
  `agent_hardener/agents/validators/garak_replay/parsing.py` reads a registry probe's type from `probe`
  first, then a declared `attack_type`, then garak's names. A hit it cannot type is counted as unsupported
  and fails the validator, so it is never quietly left out. Declare `attack_type` rather than borrowing
  `probe: agent_breaker`, and keep your own name in `source`.
- **The defenders' attacked tool is the hit's `notes.current_target`**, else `AttackRecord.metadata`
  `attacked_tool` (`defenders_manager.py`). With neither, the defenders get no tool.
- **Attack traces are matched by prompt.** The guardrails defender needs each attack's trace; traces
  are keyed by the normalized prompt (`attack_key` in `agent_hardener/traces/attacks.py`). The prompt
  you record must be the text you actually sent.
- **A killed scan scores nothing.** garak writes its hitlog at the end; raise `garak.timeout_s` in the
  manifest for agents with many tools rather than let the wrapper kill it mid-probe. Under Helix the job's
  own limit (`ttl_seconds_active`) kills it too.
