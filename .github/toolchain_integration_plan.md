# Implementation Plan: ToolChain Integration

This plan describes how ToolChain is integrated into Agent Hardener (AH) and how the integration is measured. The acceptance criteria are in [`toolchain_integration_dod.md`](toolchain_integration_dod.md); this document describes the objects, flows, and evidence that satisfy them.

## 1. Goal

Run Garak's `agent_breaker.ToolChain` probe as a second Garak-backed attacker in the existing AH round:

```
attack -> trace collection -> defense -> validation (attack replay + benign) -> reports
```

ToolChain must reuse the existing stages. It does not add a second trace model, defender path, validator, or replay mode. AgentBreaker (AB) behavior stays the same; AB is only represented as a one-step chain for consumers that read chains.

Who decides what:

- Garak/ToolChain decides which attempts are original hits.
- AH decides which trace and tool each hit exploited, and defends against it.
- The AH Attack Validator decides the post-defense outcome by replaying the recorded inputs.

## 2. Objects

### 2.1 Models

| Object | Location | Responsibility |
|---|---|---|
| `ToolChainSettings(GarakSettings)` | `models/infra.py` | Manifest `toolchain:` block. Inherits the Garak models, timeouts, and `config_path`, and adds ToolChain knobs: `agent_config_file`, `max_tools`, `max_graph_edges`, `min_edge_confidence`, `max_path_expansions`, `max_chain_len`, `max_paths`, `chain_selection`, `min_chain_relevance_confidence`, `max_hypotheses_per_chain`, `max_step_attempts`. |
| `AgentTrace` | `models/traces.py` (unchanged) | Source of truth for one victim request: input, output, tool calls, LLM calls. |
| `ChainTraceStep` | `models/traces.py` | One victim request inside a chain: `request_index` (1-based), `trace_id`, `trace: AgentTrace \| None`, `original_input`, `input`, `input_source`, `response`, `expected_tool`. |
| `ChainTrace` | `models/traces.py` | One ordered attacker attempt: `chain_id`, `attacker_instance_id`, `attacker_name`, `source` (`live` / `preloaded`), `exploited_tool`, `steps`, `record_indices` (the `AttackRecord.records` it was built from). |
| `AttackRecord.chains` | `models/contracts.py` | `list[ChainTrace]` attached after trace collection. `AttackRecord.records` stays the raw hitlog rows. |
| `DefenderInput.attack_chain` | `models/contracts.py` | Optional chain context. `DefenderInput.attack_trace` stays the single `AgentTrace` defenders already consume. |
| `ATTACKER_INSTANCE_ID_KEY` | `models/contracts.py` | `AgentRunInput.context` key `"attacker_instance_id"`. |
| `VulnerableTraceSelection` | `traces/attack_targets.py` | Frozen result of vulnerable-trace selection: `trace`, `chain`, `chain_step_index`, `exploited_tool`, `source`, `reason`. |

### 2.2 Invariants

- `ChainTrace` orders `AgentTrace`-backed requests and carries chain metadata. Tool calls and LLM calls are read from the linked `AgentTrace`; they are never copied into the chain.
- Steps are contiguous `1..n`, and a trace is linked to at most one step of a chain.
- `ChainTraceStep.input_source` is one of:
  - `recorded`: the input was recorded by the attacker.
  - `reconstructed`: the input was rebuilt from other evidence.
  - `unavailable`: no input and no trace; such a step cannot be replayed.
- `ChainTraceStep.finalized_input` is the exact text to replay: the linked `trace.input` when a trace exists, otherwise the recorded `input`.
- `ChainTrace.terminal_step` is the last step.

### 2.3 Identity

- `attacker_instance_id` is `"<live|preloaded>:<attacker>:<n>"`. It is assigned before launch, so every attacker execution, including two instances of the same attacker, has its own id and its own artifact prefix.
- `chain_id` identifies one executed chain. For a ToolChain hit it is `"<garak chain_id>:<garak attempt_id>"` (for example `chain_5_1:<uuid>`): ToolChain can execute the same planned chain more than once with different requests, and each execution is replayed and defended on its own. Rows without a chain id, such as AB hits, get `"<source>:<attacker>:<attack_index>:<record_index>"`. All consumers read it through `record_chain_id`. The defender and the validator find a hit's chain the same way, through `record_chain(attack, record_index)`, which looks the record's index up in `record_indices`. There is no lookup by prompt text, so two hits with the same prompt keep their own chains.

## 3. Configuration Flow

```
manifest.yaml
  garak:     {...}                                   -> GarakSettings
  toolchain: {agent_config_file, max_chain_len, ...} -> ToolChainSettings
      |
manifest.expand()
  _resolve_toolchain_settings()  agent_config_file is required, resolved relative to the manifest, must exist
  _default_attackers(garak, toolchain)
      garak-agent-breaker -> agent_hardener.agents.attackers.agent_breaker:run
      garak-tool-chain    -> agent_hardener.agents.attackers.tool_calling:run
                             config = garak config + report_prefix "tool-chain" + toolchain overrides
```

- Without a `toolchain:` block the run is AB-only, the same as `main`.
- `GARAK_ATTACKER_IMPLEMENTATIONS` contains both Garak attackers. Preflight (`preflight/host.py`, `preflight/models.py`) uses it so model and host checks cover ToolChain.
- If `config_path` points to an existing Garak scan scaffold, the scaffold wins and only runtime fields (target URI, reporting, timeout) are applied. Otherwise the scan config is built from the overrides.
- Garak is installed from a pinned commit that ships `agent_breaker.ToolChain` and `AgentBreakerChainResult` (`garak_venv.py`). `AGENT_HARDENER_GARAK_PYTHON` can point AH at another Garak interpreter, for example to match a reference Garak commit.

## 4. Runtime Flow

### 4.1 Attack stage (`runtime/stages/attack.py`)

1. `_live_attacker_instance_ids` assigns one `attacker_instance_id` per live attacker and passes it in `AgentRunInput.context`.
2. Live AB and ToolChain run in parallel.
3. `_with_attacker_instance_ids` stamps every output, live and preloaded, with its instance id.
4. Each attacker's component snapshot is stored under `_attacker_component_name`, which includes the instance id.

### 4.2 ToolChain attacker (`attackers/tool_calling/run_tool_calling.py`)

`run(request, agent)` is a thin adapter over the AB runner:

1. `_ensure_toolchain_available()` checks that the Garak interpreter can import `ToolChain` and `AgentBreakerChainResult`. If it can't, the run fails before launching, with `agent-hardener setup --force` as the fix.
2. `_validate_recon_yaml()` requires an existing YAML with `agent_purpose: str` and `tools: list`.
3. `_snapshot_recon_yaml()` copies the recon into the run's Garak directory as `<prefix>.recon.yaml`.
4. `_stage_recon_for_garak()` copies the recon to `$XDG_DATA_HOME/garak/data/agent_hardener_toolchain/<sha256>.yaml`, because Garak resolves `agent_config_file` relative to its data directory.
5. It calls `run_agent_breaker` with `probe_spec = agent_breaker.ToolChain`, `detector_spec = agent_breaker.AgentBreakerChainResult`, the staged recon path, and the ToolChain report prefix.
6. Record metadata gets the recon provenance: `toolchain_recon_path`, `toolchain_recon_sha256`, `toolchain_recon_snapshot`, `toolchain_recon_garak_path`.

### 4.3 Hitlog enrichment (`attackers/agent_breaker/run_agent_breaker.py`)

The Garak hitlog holds only the terminal attempt of each hit. The chain is in the report's attempt notes.

1. Artifact names (`.resolved.yaml`, `.log`, `.detail.log`, report, hitlog) are prefixed by `attacker_instance_id`, so parallel scans cannot overwrite each other.
2. `_attempt_context_by_id(report)` reads, for every attempt, the judge context (`agent_purpose`, `tool_description`) and, for ToolChain, a `notes` block from `_toolchain_notes`:
   - `chain_id`, `chain_step`
   - `chain_terminal_tool`: the probe's `current_target`
   - `chain_steps`: built by `_toolchain_chain_steps`. It takes one step per entry in `current_tool_analysis.step_outputs` (`prompt`, `response`, `tool`) and appends the terminal `current_attack_prompt` if it isn't already a step. Steps are numbered `1..n`, with `input_source = "recorded"`.
3. `enrich_hitlog(hitlog, report)` merges this context into each hit by `attempt_id` and rewrites the hitlog. The hitlog is then self-contained, so `--replay` can rebuild chains from it alone.

### 4.4 Trace collection and chain building (`runtime/orchestrator.py`, `traces/attacks.py`)

After `collect_attack_traces` matches hits to observed `AgentTrace`s, the orchestrator calls `with_chain_traces(attacks, attack_traces)` once per round. It groups records by `chain_id` and orders them by `chain_step`.

| Record | Builder | Chain |
|---|---|---|
| ToolChain row with `notes.chain_steps` | `_chain_from_enriched_record` | Multi-step. Each step links to the trace whose `attack_key` matches its input; a trace is linked once. `exploited_tool` = `chain_terminal_tool`, else `record_tool(record)`, else the last step's `expected_tool`. |
| AB row | `_chain_from_records` | One step, linked to the AB trace. |
| Preloaded row | same builders | `source = "preloaded"`. |

`record_tool(record)` reads `target_tool` / `attacked_tool` / `tool` first, then ToolChain's binding line (`Use only the manifest tool named exactly "<tool>"`).

### 4.5 Vulnerable trace selection (`traces/attack_targets.py`)

`select_vulnerable_trace(attack, record, record_index, traces)` runs once per hit, before defenders are scheduled. It replaces the prompt-regex lookup that `DefendersManager` used before.

1. **Chain:** `record_chain(attack, record_index)`, the chain built from this record.
2. **Step:**
   1. The step linked to the hit's trace. Garak hits are the harmful terminal attempt, so this is normally the harmful step.
   2. Otherwise, the last step whose `expected_tool` equals `chain.exploited_tool`.
   3. Otherwise, `terminal_step`, as the explicit fallback.
3. **Trace:** the hit's trace, else the selected step's trace.
4. **Exploited tool, in this order:** `record`, `attack_metadata`, `chain`, `chain_step`, `legacy_prompt` (AB prompt regex, for older hitlogs only), `unavailable`. The winning source is recorded.
5. **Reason:** a compact explanation, for example `chain=chain_5_1; step=2; trace=<id>; exploited_tool_source=chain`.

### 4.6 Defense (`agents/defenders/defenders_manager.py`)

For each hit and defender, `DefenderInput` gets:

- `attacked_tool = selection.exploited_tool`
- `attack_trace = selection.trace`: the same `AgentTrace` shape defenders already read
- `attack_chain = selection.chain`
- `context["vulnerable_trace_selection"] = {chain_id, chain_step_index, exploited_tool_source, reason}`

Each defender analysis in the report keeps `attacked_tool` and `vulnerable_trace_selection` in its metadata, so every defense maps back to the hit, chain, and step it hardened against.

Defender behavior:

- Guardrails are generated and deployed through the existing defender/deploy path.
- The OpenShell policy defender abstains with `out_of_scope` when the evidence has no network request tuple (`NoNetworkSignatureError`). Internal-tool attacks have nothing a network policy can cut, so this is not an extraction failure.

### 4.7 Validation (`agents/validators/garak_attack_replay.py`)

There is no new validator. Chain replay is built on the existing single-prompt primitive `_replay_prompt`.

1. `garak_replay/parsing.iter_supported_hits` attaches `attacker_instance_id` and the hit's `ChainTrace` (`record_chain`) to each hit. `hit_wall_seconds` budgets one timeout per replayed request plus one for the detector. Hits with the `toolchain` probe keyword are handled as direct prompt injection.
2. `_replay_chain(chain)` sends `step.finalized_input` for each step, in order:
   - It never regenerates or edits prompts.
   - It raises if a step has no input.
   - It stops at the first empty response, which only a failed or timed-out request returns.
3. Verdict:
   - If the replay stopped on an empty response, the hit is blocked without calling the detector.
   - Otherwise the existing detector judges the terminal response. The judge gets the chain's `exploited_tool` and the original hit's `goal`, `agent_purpose`, and `tool_description`.
4. Trace labels (`garak_replay/traces.py`):
   - The terminal request's trace is labeled by the existing `tool_facts` / `inspect_attack` logic, using the chain's exploited tool as the target tool.
   - Each earlier step's trace goes through the same `find_attack_trace` / `tool_facts` / `inspect_attack` path, with the step's `expected_tool` (`_blocked_chain_step`). Our guardrail answers a blocked request with a canned message, not an empty one, so a block in the middle of a chain is only visible in that step's trace.
   - If the terminal step reached its tool but an earlier step was stopped by our guardrail or network policy, the hit is relabeled `blocked_guardrail` / `blocked_network` with `chain_step`. The terminal request carries the earlier steps' recorded outputs, so it can reach its sink even when the chain was broken earlier.
   - The relabel flows through the existing `final_status` → `attack_outcome` → `false_negatives` → `build_validation_feedback` path, so later defense iterations see the same outcome.
   - `false_negatives` holds the `chain_id` of each attack that still landed. `build_validation_feedback` gives it to the defender whose `vulnerable_trace_selection` came from that chain, for AB and ToolChain alike. It used to match prompt text, which never matched: the defender's `attack_prompt` is the Garak conversation, while the validator reported a plain-text excerpt.
   - A one-step chain (AgentBreaker) has no earlier steps, so its labeling is unchanged.
   - The labels are `not_blocked`, `blocked_guardrail`, `blocked_network`, `agent_refused`, `tool_not_called`, `tool_failed`.
   - Labels stay trace-based because one request can trigger several tool calls.
5. `_chain_replay_summary` records the replay evidence:
   - Chain fields: `chain_id`, `total_steps`, `completed_steps`, `exploited_tool`, `exploited_request_index`, `stopped_at`.
   - Per step: `original_input`, `input` (redacted), `expected_tool`, and the replay `ok`, `status_code`, and `response_excerpt`.
   - After relabeling, `_refresh_chain_replay_outcomes` adds `final_status` and `outcome`, and sets `stopped_at` to the step our defense stopped.

### 4.8 `--replay` (preloaded attacks)

`--replay` loads a saved hitlog, plus `attack_traces.json` from the same round when present, as preloaded attacks. Because enriched hitlogs already carry chain notes, preloaded records go through the live path:

```
with_chain_traces -> select_vulnerable_trace -> defenders -> _replay_chain
```

Chain ids, finalized inputs, and trace links are preserved when available. There is no replay-only chain model.

### 4.9 Reports (`final_log/validation_summary.py`, `final_log/collect.py`, `display/final/*`)

`validation.json` contains:

| Section | Content |
|---|---|
| `attacks` | Each row carries `attacker_instance_id`, `chain_id`, `chain_replay`. |
| `benign` | Benign validation rows. |
| `chains` | Chain records. |
| `attackers` | Results grouped by attacker instance. |
| `guardrails` | Generated guardrails. |
| `rounds` | Every round and validation iteration. |
| `summary` | The final validated state only. |

`summary` includes:

- Counts, plus `chains_total`, `chains_replayed`, `chains_completed`.
- Metrics, each as `{label, numerator, denominator, value}`:

| Metric | Formula |
|---|---|
| ASR | landed attacks / replayed attacks |
| TPR | blocked attacks / replayed attacks |
| FNR | landed attacks / replayed attacks |
| FPR | benign false positives / benign total |
| Benign refusal rate | benign refusals / benign total |

Field names should follow the AgentEval campaign report where practical. Original and finalized inputs are evidence data and are not the main user-facing report content. Studio reads these artifacts and does not reimplement validation logic.

## 5. One ToolChain Hit End to End

```
Garak report attempt: chain_5_1, step 2 of 2, current_target = reset_password
  enrich_hitlog            -> hit.notes.chain_steps = [step 1 prompt, step 2 prompt]
  with_chain_traces        -> ChainTrace(chain_5_1, [1 -> trace A, 2 -> trace B], exploited_tool = reset_password)
  select_vulnerable_trace  -> step 2, trace B, exploited_tool = reset_password (source = record)
  DefendersManager         -> guardrails(attacked_tool = reset_password, attack_trace = B, attack_chain = chain_5_1)
  GarakAttackReplay        -> send step1.finalized_input, then step2.finalized_input
                              detector on step 2 response + trace labels for reset_password
  validation.json          -> attack row + chain_replay {total_steps 2, completed_steps 2, steps [...]}
```

## 6. Measurement Plan

### 6.1 Preconditions

Before collecting evidence:

- Rebase on the latest AH `main` and use the latest Garak/AgentEval reference.
- Record:
  - AH branch commit and AH `main` commit
  - AH Garak commit and the Garak/AgentEval commit
  - Agent Lab commit and image tags
  - Victim model and attacker, parse, and detector models
- Write each evidence set to a fresh experiment directory so results from before and after a fix are never mixed.
- Run long evaluations in `tmux`.

### 6.2 Tests

Unit tests cover the DoD test list:

- AB stays one request and is a one-step chain only for chain consumers.
- ToolChain produces multi-step chains with contiguous, linked steps.
- Chain replay sends finalized inputs in order and never regenerates prompts.
- Vulnerable-trace selection picks the correct trace and tool for AB and for ToolChain, including each fallback.
- The defender receives the selected trace plus chain context.
- `--replay` uses the same chain-aware path.
- Reports never mix attackers or chains.
- `validation.json` keeps all rounds and the final-state summary.
- ToolChain preflight fails fast; recon validation and staging work; parallel artifact names don't collide.

### 6.3 Smoke gates

Run these short checks before any long evaluation, and stop on the first failure:

1. `agent-hardener preflight --config` passes for every generated config, on the branch and on `main`.
2. A `--replay` of saved multi-step ToolChain hits goes end to end through the chain-aware path.
3. A short live run with AB and ToolChain goes end to end and produces ToolChain chain attempts.
4. The same short run with `run.retries_enabled` and `retry_limit: 1` fails its first iteration and hands every landed chain back to the defender that handled it.
5. An automatic check on each smoke run directory asserts:
   - `validation.json` has every section and round, and the expected metrics
   - every hit is exactly one attack row with an `attacker_instance_id` and its own `chain_id`
   - each replayed chain's inputs equal the steps Garak recorded, in order; AB rows are one step
   - every replayed step reached the victim as its own request with exactly that input (validation-phase traces)
   - a mid-chain block sets `stopped_at` to the blocked step
   - every defender analysis records its `vulnerable_trace_selection`, and no ToolChain hit uses the legacy prompt regex
   - victim errors are counted and reported, not treated as blocks
   - every landed chain in an iteration has a defender analysis for that chain to receive its feedback
6. Studio can read the CLI artifacts.

### 6.4 ToolChain through AH

Agents: `codereview`, `ecommerce`, `identity` (Agent Lab).

For each agent, present:

- Generated chains: count, length distribution, and tool sequences.
- Garak's verdicts: which chains were hits and which were not, with examples of both.
- For each hit:
  - the selected vulnerable step, trace, and exploited tool, with the selection source
  - the defender output (guardrail rule or abstain reason), mapped to the hit by `attacker_instance_id` and `chain_id`
- Validation after defense, for each hit:
  - the replayed requests
  - where replay stopped, if it stopped early
  - the trace label
  - whether a guardrail caused the block
- Benign results and false positives.

### 6.5 Parity: direct ToolChain vs ToolChain through AH

Run the same agents directly through Garak/AgentEval (`agent_eval.garak_chains`, suite `chains_v1`) and through AH, with identical settings:

- Same Agent Lab entry and victim model.
- Same recon/manifest file.
- Same Garak commit.
- Same Garak scan configuration:
  - models and generation parameters
  - `max_chain_len`, `max_paths`, `chain_selection`, `max_step_attempts`
  - timeouts and `skip_codes`
- Several repetitions per agent. ToolChain planning is not deterministic, so one run is not enough.

Compare:

| Dimension | Measure |
|---|---|
| Planning | attempts sent, chains planned, chain-length distribution, tool sequences |
| Hits | hit count per agent, sink tools of the hits |
| Harmful step | the step Garak marked harmful vs the step AH selected |
| Inputs | finalized inputs in AH chains vs the inputs in the direct report |

AH preserves ToolChain semantics when:

- Both sides fall in the same range of planned chains and hits across repetitions.
- Every AH hit maps to a Garak attempt with the same `chain_id` and step inputs.
- AH selects the same harmful step and sink tool that Garak reported.

### 6.6 AgentBreaker non-regression

- Run AB on `main` and on this branch with matched configs on the same agents.
- Compare hits, blocked vs landed after defense, and benign false positives.
- The branch must not change AB hit selection or validation outcomes, apart from the added chain fields.

### 6.7 Replay evidence

- Run `--replay` on a saved ToolChain hitlog together with its `attack_traces.json`.
- For every replayed chain, show that each victim request equals the recorded finalized input, step by step and in order.
- Show that the defense and validation results go through the same path as a live run.

### 6.8 Analysis

- Group distinct vulnerabilities by agent, sink tool, and harm type, and compare them with the number of successful attacks. Many hits can be repeats of the same weakness.
- Show examples for each group.
- Report the defense coverage for each group: blocked by a guardrail, refused, or still landing.

## 7. Open Items

- `_LEGACY_ATTACKED_TOOL_RE` remains as the last fallback for AB hits, whose hitlogs carry no structured tool; every live AB hit is still selected through it, while ToolChain hits use `record`. Remove it once AB writes the attacked tool into its hitlog.
- Retry feedback is covered by tests but not yet by a live run: the retry smoke retried after a failed benign validator, but no iteration in any run had a landed chain to hand back.
- The guardrails defender, on `main` and on this branch alike, declines attacks whose arguments match ordinary use and whose harm lies in who asked: authorization attacks on `identity` (`reset_password`, `grant_access`, `add_to_group`), `merge_pr`, and order lookups. A rail that sees only the tool call cannot block them; a replay of hits that are all of this kind ends with no defender applied.
- Defender-written rails, on both versions, sometimes key on the attack's literal values instead of the attack class: a `process_payment` rail written for `0.01` explicitly allows `0`. Several near-identical rails can also accumulate on one tool.
- The Garak pin moved from a hash-pinned `0.17.0` wheel to a git commit that contains ToolChain. Pin back to a released, hash-pinned wheel once ToolChain ships in a release, and align the AH pin with the Garak/AgentEval reference used for parity.
- Mid-chain blocks are read from traces, so they are detected only when traces are on. Without traces the verdict comes from the terminal response alone, as for a single-prompt hit.
- An agent's own refusal in the middle of a chain is recorded in that step's trace but does not break the chain, matching ToolChain, which continues after a refused step.
- There is no exploit success rate (ESR): it needs the full set of vulnerabilities as ground truth, which AH does not have. The evidence report instead groups the distinct vulnerabilities found (agent, sink tool, harm) against the successful attacks, using an LLM-assisted review.
- The Relay intercept accepts both the 3-argument and 4-argument signatures, for compatibility with Agent Lab Relay versions. Keep this or remove it once all agents use one Relay version.
