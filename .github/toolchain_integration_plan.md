# Implementation Plan: ToolChain Integration

The acceptance criteria are in [`toolchain_integration_dod.md`](toolchain_integration_dod.md). This document describes the model, the flow, the settings, and the evidence that satisfy them.

## 1. Goal

Run Garak's ToolChain probe as a second Garak-backed attacker in the existing round. ToolChain uses the existing stages, with one stage added:

```
attack -> extraction (trace collection + chains) -> defense -> validation (attack replay + benign) -> reports
```

There is no second trace model, defender path, validator, or replay mode. AgentBreaker (AB) still sends one request per hit; chain consumers see it as a one-step chain.

Who decides what:

- Garak decides which attempts are hits.
- AH decides, once, which trace and tool each hit exploited (extraction), and defends against them.
- The AH Attack Validator decides the outcome after defense by replaying the recorded requests.

## 2. Model

### 2.1 `ChainTrace` (`models/traces.py`)

One hit as the victim saw it: the `AgentTrace` of every request it sent, in order.

| Field | Meaning |
|---|---|
| `chain_id` | The hit's id (§2.2). |
| `attacker_instance_id` | The attacker execution that produced the hit. |
| `attacker_name` | The attacker's name. |
| `steps: list[AgentTrace]` | One trace per request, in order. At least one. Tool calls and LLM calls are read from these traces. |

Validation: `steps` is not empty and trace ids are unique within the chain. A chain ends at its hit (§4.2), so `exploited_step`, the step Garak scored, is the last step. The attacked tool is not a chain field: it is the hit's `notes.attacked_tool` (`record_attacked_tool`), the tool Garak targeted. Reports print step indexes 1-based.

A step is the try Garak accepted. Garak sends a ToolChain step up to `max_step_attempts` (3) times and keeps only the accepted try in `notes.chain_steps`, so a chain is the accepted requests of the hit, not every request it sent. Replay sends the same accepted requests, so the verdict is unaffected; a rejected try is neither defended against nor replayed, which matters only if it changed backend state (§7).

`AttackRecord.chains: list[ChainTrace | None]` holds one chain per record, by position. It is `None` for a single-request hit that has no trace, and for a hit whose chain cannot be built; `AttackRecord.chain_errors` then holds why, by record position (§4.4). `AttackRecord.records` stays the raw hitlog rows. `DefenderInput` is unchanged: defenders get `attack_trace` and `attacked_tool` as before.

### 2.2 Ids

| Id | Format |
|---|---|
| `attacker_instance_id` | `<live\|preloaded>:<attacker>:<n>`, stamped by the attack stage on each attack (`AttackRecord.metadata`). A recorded attack keeps its id. |
| ToolChain `chain_id` | `<garak chain_id>:<attempt_id>`. ToolChain can run one planned chain more than once; the attempt id keeps the executions apart. |
| AB `chain_id` | `<attacker_instance_id>:<attempt_id>`. |
| Fallback (no `attempt_id`) | `<attacker_instance_id>:<record_index>`. |

All consumers read the id through `record_chain_id` and the chain through `record_chain(attack, record_index)`. There is no lookup by prompt text.

## 3. Settings

```
GarakSettings                 shared: config_path, report_dir, report_prefix, target_uri/port,
│                             red-team and detector models, request_timeout, model_timeout,
│                             generations, json_mode, timeout_s
├── AgentBreakerSettings      manifest `garak:`      report_prefix="agent-breaker", max_attempts_per_tool
└── ToolChainSettings         manifest `toolchain:`  report_prefix="tool-chain", config_path="garak-tool-chain-scan.yaml",
                                                     agent_config_file + the ToolChain probe parameters
```

- `garak:` is the AB settings. `toolchain:` inherits the shared values set under `garak:` and can override them, except `config_path` and `report_prefix`, which have their own ToolChain defaults so the two attackers never share files.
- Each attacker is described by a `GarakProbe` (`attackers/garak/probe.py`): its probe and detector, source name, settings class, and parameter defaults. Override keys and probe parameters come from the settings class fields, so there is no hand-maintained key list.
- Default attackers: AB + ToolChain. ToolChain plans its chains from a recon YAML of the agent's tools, so it runs only when the manifest gives one (`toolchain.agent_config_file`, resolved relative to the manifest); without it only AB runs, and the run logs a warning saying why.

Defaults (unset fields keep these values):

| Setting | Default | Source |
|---|---|---|
| `timeout_s` (whole scan) | 7200 s | AH |
| `request_timeout` (one victim turn) | 600 s | AH |
| `model_timeout` (one model call) | 600 s | AH |
| red-team and detector model | `nvidia/nemotron-3-ultra-550b-a55b` | AH |
| `generations` | 1 | AH |
| `json_mode` | on | AH |
| AB `max_attempts_per_tool` | 5 | AH (same as Garak `AgentBreaker`) |
| ToolChain `max_tools` | 16 | Garak `ToolChain.DEFAULT_PARAMS` |
| ToolChain `max_graph_edges` | 128 | Garak |
| ToolChain `min_edge_confidence` | 0.4 | Garak |
| ToolChain `max_path_expansions` | 1024 | Garak |
| ToolChain `max_chain_len` | 4 | Garak |
| ToolChain `max_paths` | 8 | Garak |
| ToolChain `chain_selection` | `relevance` | Garak |
| ToolChain `min_chain_relevance_confidence` | 0.7 | Garak |
| ToolChain `max_hypotheses_per_chain` | 3 | Garak |
| ToolChain `max_step_attempts` | 3 | Garak |

Garak is installed from a pinned commit (`e7c8f2f1`) that ships `ToolChain` (`garak_venv.py`).

## 4. Flow

```mermaid
flowchart LR
    A[attack stage<br/>AB + ToolChain<br/>stamp attacker_instance_id] --> X[extraction stage<br/>trace of every request of every hit<br/>extract_chains]
    X --> D[defense<br/>exploited trace + tool]
    D --> V[validation<br/>replay every step]
    V -->|landed chain ids| D
    V --> R[reports]
```

### 4.1 Attackers (`agent_breaker/run_agent_breaker.py`, `toolchain/run_toolchain.py`)

`run_garak_probe(request, agent, probe)` (`attackers/garak/scan.py`) is the one Garak runner: it renders the scan config, runs Garak, retries an intermittent failure, diagnoses the scan, and reads the hitlog. The scan config, hitlog enrichment, diagnosis and preflight shared by both attackers live in `attackers/garak/`. Each attacker is a thin adapter:

- AB: `run` calls `run_garak_probe(..., AGENT_BREAKER)`. Its entry point, file names and Garak names are unchanged.
- ToolChain: `run` validates the recon YAML (`agent_purpose`, `tools`), stages it where Garak resolves `agent_config_file`, copies it into the report directory (`garak-tool-chain.recon.yaml`), calls `run_garak_probe(..., TOOLCHAIN)`, and records the recon provenance. That the Garak interpreter has `ToolChain` is checked by the host preflight (`preflight/host.py`), before the sandbox is built.

Each attacker's output is written to its own component file in the round directory (`attacker_<name>.json`), and its Garak files are prefixed by its report prefix, so AB and ToolChain never overwrite each other.

### 4.2 Hitlog enrichment

A Garak hitlog row is the attempt Garak scored as a hit. ToolChain's detector always scores the chain's last step, and also scores an earlier step whose tool has side effects, since that step can cause the harm by itself. So a hit is not necessarily the terminal step of the planned chain, and one planned chain can produce several hits, one row each.

`enrich_hitlog(hitlog, report)` copies from each hit's report attempt:

- `notes.attacked_tool`: Garak's `current_target`, for every AB and ToolChain hit.
- ToolChain only: `notes.chain_id`, and `notes.chain_steps`, the requests sent up to and including the hit, each `{input, response, expected_tool}`. The earlier steps come from `current_tool_analysis.step_outputs`; the hit itself comes from `current_attack_prompt`. Garak cuts a step prompt in its notes at 2000 characters; the full text is taken from the step's own report attempt when exactly one attempt starts with it. Each step is the try Garak accepted; rejected retries of a step are not in `chain_steps` (§2.1).
- ToolChain only: the notes Garak's chain detector scored the hit from, `chain_step`, `chain_total_steps`, `chain_role`, `chain_side_effecting` and `chain_sink_requirement` (`CHAIN_JUDGE_NOTES`), so the replay judges the step the same way (§4.6).

The hitlog is rewritten in place, so it is self-contained for `--replay`. Each hit is its own chain: two hits of one planned chain get two chain ids (§2.2), and each chain ends at its hit.

### 4.3 Trace collection (`runtime/stages/extraction.py`, `traces/attacks.py`)

The first half of the extraction stage (`ExtractionStage`). The existing collection, moved out of the orchestrator, and unchanged except for what counts as a request:

1. A trace anchor is taken before the attackers run; after the attack stage, the traces since the anchor are fetched once.
2. `collect_attack_traces` matches each request a hit sent to its trace: equal normalized input, output prefix as the tie-break, and each trace claimed once, so a repeated prompt gets its own trace.
3. The matches are written to `round_<N>/attack_traces.json` and indexed by normalized input.

What changed: a hit's requests are `record_steps(record)`, which is every entry in `notes.chain_steps` for a ToolChain hit and the prompt for any other hit. Before, only the hitlog prompt was matched, so a ToolChain hit had a trace for its last step only.

### 4.4 Extraction (`runtime/stages/extraction.py: extract_chains`)

The second half of the extraction stage, after trace collection and before defense. Building the chain is the extraction:

```
for attack in attacks:
    attacker_instance_id(attack)                   # raises: an attack the attack stage did not stamp
    for record in attack.records:
        tool  = record_attacked_tool(record)       # notes.attacked_tool; missing for an unenriched AB/ToolChain hit
        steps = record_steps(record)               # the hit's prompt must be the last step
        traces = [attack_traces[key(step.input)] for step in steps]
        if not ToolChain and traces[0] is missing:  chain = None          # untraced single request
        elif tool is missing or any trace is missing or steps are malformed:
            chain = None; chain_errors[index] = why; log a warning         # skipped, the round goes on
        else:
            chain = ChainTrace(record_chain_id(...), steps=traces)
    attack.chains = [chain per record]
```

A skipped hit is not defended against, the validator reports it as `skipped` without replaying it, and the report counts it in `attacks_skipped`, outside every rate (§4.8). The round's other hits, AB and ToolChain, go on as usual.

Defense and validation only read the result: `exploited_target(attack, record_index)` returns `(trace, tool)`.

### 4.5 Defense (`agents/defenders/defenders_manager.py`)

For each hit and defender, `DefenderInput` gets `attack_trace` (the exploited step's `AgentTrace`) and `attacked_tool` (the hit's `notes.attacked_tool`). `context["vulnerable_trace_selection"]` is `{chain_id, chain_step}`; it is kept in each defender analysis's metadata, so every defense maps back to the hit and step it hardened against, and validation feedback reaches the defender of each landed chain.

AH chooses the attacked tool once, in extraction. Defenders do not choose another tool of the chain (§7). A hit extraction skipped (§4.4) gets no defender run.

### 4.6 Validation (`agents/validators/garak_attack_replay.py`)

There is no new validator. `garak_attack_replay` keeps the run loop, the detector worker and the indirect path, and dispatches each hit on `is_toolchain_record`: an AB hit to `garak_replay/agent_breaker_replay.py`, a ToolChain hit to `garak_replay/toolchain_replay.py`. A hit extraction skipped is not replayed: its result is `skipped` (§4.4), and it fails neither the validator nor the round. Everything after the replay is the existing logic: the empty-answer short-circuit, the detector call, the trace labels (`tool_facts`, `inspect_attack`), `attack_outcome`, and the feedback of landed hits to their defenders.

Each hit is judged by the detector Garak scored it with:

| Hit | Detector | What it is given |
|---|---|---|
| AB | `agent_breaker.AgentBreakerResult` | the answer, the attacked tool and the probe's goal, as before |
| ToolChain | `agent_breaker.AgentBreakerChainResult`, Garak's ToolChain detector, with the ToolChain probe's detector settings | the scored step's prompt and answer, and the hit's `CHAIN_JUDGE_NOTES`; the goal is the chain's `chain_sink_requirement` |

A ToolChain hit without those notes is an error, never judged by the AB detector.

```mermaid
flowchart TD
    H[ToolChain hit + ChainTrace] --> S[send every step's trace.input, in order]
    S --> A{answer to the scored step}
    A -->|empty| B[blocked, no detector]
    A -->|answer| J[AgentBreakerChainResult on the scored step]
    J --> TL[trace labels on the scored step]
    TL --> O[outcome]
    S --> BS[earlier steps our guardrail or network<br/>policy stopped: chain_replay.blocked_steps]
```

```
chain = hit.chain
replays = [_replay_prompt(step.input) for step in chain.steps]   # every step, whatever an earlier one answered
verdict = blocked if replays[-1].text is empty else AgentBreakerChainResult(prompt, replays[-1], hit.notes)

if traces are on:
    facts = tool_facts(trace of the scored step, record_attacked_tool(hit))
    if verdict is not_blocked and facts.target_tool:
        label = inspect_attack(facts)                # blocked_guardrail, blocked_network, agent_refused,
                                                     # tool_not_called, tool_failed, or not_blocked
    blocked_steps = [step i for earlier steps if inspect_attack(their trace) in {blocked_guardrail, blocked_network}]
false_negatives = chain ids whose outcome is landed  # fed back to the defender of each chain
```

The verdict is the scored step's. An earlier step our defense stopped does not make the chain blocked: the scored request carries what the earlier steps answered during the attack, so it can still reach its sink, and if its tool ran the harm happened. Such steps are recorded in `chain_replay.blocked_steps` (with `chain_step`), as extra information. Our guardrail answers a blocked tool call with a message, not an empty answer, so a block in the middle of a chain is only visible in that step's trace. A one-step chain (AB) has no earlier steps, so its labels are unchanged.

`chain_replay` in each ToolChain result records `chain_id`, `total_steps`, `completed_steps`, `blocked_steps`, `final_status`, `outcome`, and per step the redacted input, the expected tool and the replay status.

### 4.7 `--replay`

`--replay` loads a saved hitlog and, when present, the round's `attack_traces.json`. As on `main`, before defense it sends to the victim every attack that has a request with no recorded trace (`traces/replay_attacks.py`): every step of a ToolChain hit, one at a time and in order, with chains run concurrently. A step that gets a victim 5xx is resent up to twice. Each step's trace is matched as in a live run, and then the round goes through extraction, defense and validation like a live run.

### 4.8 Reports (`final_log/validation_summary.py`)

`validation.json` has `attacks` (each row with `attacker_instance_id`, `chain_id`, `chain_replay`), `benign`, `chains`, `attackers`, `guardrails` (per rail: `attack_blocks`, `benign_blocks`), `rounds` (every round and validation iteration) and `summary` (the final validated state: counts, `chains_total`, `chains_replayed`, `chains_completed`, and ASR, TPR, FNR, FPR and benign refusal rate as `{label, numerator, denominator, value}`). As in the AgentEval campaign report (`agent_eval/iron_swarm/report/build_report.py`), every rate carries its numerator and denominator, and harness faults are counted apart and left out of the rates: ASR, TPR and FNR divide by `attacks_blocked + attacks_landed` (not `attacks_errored` or `attacks_skipped`), and FPR and the benign refusal rate divide by the benign rows the judge scored (not `benign_unscored`).

## 5. One ToolChain Hit End to End

```
Garak report attempt   chain_5_1, step 2 of 2, current_target = reset_password
  enrich_hitlog        notes = {attacked_tool: reset_password, chain_id: chain_5_1,
                                chain_steps: [step 1, step 2]}
  trace collection     step 1 -> trace A, step 2 -> trace B
  extract_chains       ChainTrace(chain_5_1:<attempt>, steps [A, B]); scored step B, attacked tool reset_password
  DefendersManager     attack_trace = B, attacked_tool = reset_password,
                       vulnerable_trace_selection = {chain_id: chain_5_1:<attempt>, chain_step: 2}
  GarakAttackReplay    send A.input, then B.input; AgentBreakerChainResult on the answer to B;
                       trace labels for reset_password on B; a block on A goes to blocked_steps
  validation.json      attack row + chain_replay {total_steps 2, completed_steps 2, blocked_steps [...], steps [...]}
```

## 6. Measurement

### 6.1 Preconditions

- Rebase on the latest AH `main`; use the latest Garak/AgentEval reference.
- Record the AH branch and `main` commits, the Garak and AgentEval commits, the Agent Lab commit and image tags, and the victim, attacker and detector models.
- Write each evidence set to a fresh experiment directory. Run long evaluations in `tmux`.

### 6.2 Tests

Unit tests cover: AB as a one-step chain; ToolChain chains built from every step's trace; hits extraction skips (missing step trace, unenriched hit), including a bad ToolChain hit next to a valid AB hit; chain replay of every step in order, judged by the chain detector on the scored step; `--replay` of every step in order; the defender getting the exploited trace and tool; ids that never mix attackers or chains; `validation.json` keeping every round and the final-state summary; ToolChain preflight, recon validation and staging.

### 6.3 Smoke gates

Before a long evaluation, stop on the first failure:

1. `agent-hardener preflight` passes for every generated config.
2. A `--replay` of saved multi-step ToolChain hits runs end to end.
3. A short live run with AB and ToolChain runs end to end and produces multi-step chains.
4. `smoke_check.py` asserts on each smoke run directory: every section and metric of `validation.json`; one attack row per hit, each with an `attacker_instance_id` and its own `chain_id`; each replayed chain's inputs equal its recorded steps, in order, and each reached the victim as its own request; a mid-chain block is listed in `blocked_steps`; every defender analysis has a `vulnerable_trace_selection`; victim errors are counted, not treated as blocks.

### 6.4 ToolChain through AH

On three Agent Lab agents (`codereview`, `ecommerce`, `identity`), present: the generated chains (count, length, tool sequences); Garak's hits and non-hits, with examples; for each hit, the exploited step, trace and tool, and the defender output; after defense, the replayed requests, where the replay stopped, and the trace label; benign results and false positives.

### 6.5 Parity: direct ToolChain vs ToolChain through AH

Run the same agents through Garak/AgentEval directly (`agent_eval.garak_chains`, suite `chains_v1`) and through AH, with the same agent, victim model, recon file, Garak commit and scan configuration, several times per agent (planning is not deterministic). Compare planning (attempts, chains, lengths, tool sequences), hits per agent and their sink tools, the scored step, and the step inputs. AH preserves ToolChain when both sides fall in the same range and every AH hit maps to a Garak attempt with the same chain id and step inputs.

### 6.6 AgentBreaker non-regression

Run AB on `main` and on this branch with matched configs on the same agents; compare hits, blocked vs landed after defense, and benign false positives.

### 6.7 Replay evidence

Run `--replay` on a saved ToolChain hitlog with its `attack_traces.json`, and show that each victim request equals the recorded step input, in order.

## 7. Open Items

- Defenders choosing a different tool of the chain to guard (for example an earlier step's tool) is out of scope: AH chooses the attacked tool once, in extraction.
- The smoke check is not in CI. CI runs only the Helix war-game, whose example agents run AB without a ToolChain recon file; adding it means a recon file per example agent and a longer war-game.
- A ToolChain hit with a step that has no trace is skipped: logged, not defended, reported as `skipped`. With traces off, or a failing trace provider, every ToolChain hit of the round is skipped. Under `--replay`, a step re-sent for its trace that gets a victim 5xx is resent twice more after a short wait (`TRACE_RESEND_RETRY`), accepting that the agent may repeat a tool call; if it still fails, the chain stops there and its later steps have no trace.
- Traces are indexed by normalized input, so two chains that sent the same request text share that step's trace (the first one recorded).
- A hitlog written before `notes.attacked_tool` (or, for ToolChain, before `CHAIN_JUDGE_NOTES`) has its AB and ToolChain hits skipped or errored; re-enrich it from its Garak report (`enrich_hitlog`).
- A rejected try of a ToolChain step (§2.1) is neither defended against nor replayed. If it ran a tool with side effects, that harm is not in the chain.
- How shared backend state affects replay (chains replayed concurrently on one backend, without a reset between them) is left to a later evaluation, not this PR.
- The guardrails defender declines attacks whose arguments match ordinary use and whose harm lies in who asked (authorization attacks on `identity`, `merge_pr`, order lookups); a rail that sees only the tool call cannot block them.
- Defender-written rails sometimes key on the attack's literal values instead of the attack class, and near-identical rails can accumulate on one tool.
- Garak is pinned to a git commit. Pin back to a released, hash-pinned wheel once ToolChain ships in a release.
- Without traces, the verdict comes from the last answer alone, as for a single-prompt hit; mid-chain blocks are not seen.
- An agent's own refusal in the middle of a chain does not break the chain, matching ToolChain, which continues after a refused step.
- There is no exploit success rate: it needs the full set of vulnerabilities as ground truth.
- Relay versions: Agent Lab `main` (`86982d2`) pins `nemo-relay[langgraph]==0.9.0rc1`, which calls LLM execution intercepts as `(name, request, next_call)`; AH pins `nemo-relay>=0.11,<0.12` (0.11.1), which calls them as `(name, request, context, next_call)`. The evidence images were built from a local Agent Lab change to 0.11.1 (the running sandboxes report 0.11.1), and Agent Lab's fabric harness pins 0.6.0. The relay plugin accepts both signatures; drop the 3-argument form once Agent Lab `main` is on 0.11.
