# Definition of Done: ToolChain Integration

This stage is done when ToolChain runs through the existing Agent Hardener flow, produces chain-aware artifacts, and there is enough evidence to judge whether defense and validation respond correctly to it. The design is in [`toolchain_integration_plan.md`](toolchain_integration_plan.md).

## Scope

- ToolChain is a second Garak-backed attacker. AB and ToolChain share one Garak runner (`run_garak_probe`); each is a thin adapter with its own settings (`AgentBreakerSettings`, `ToolChainSettings`, both `GarakSettings`).
- The default attackers are AB + ToolChain. ToolChain needs a recon YAML (`toolchain.agent_config_file`); without one only AB runs, with a warning that says why.
- AgentBreaker behavior is unchanged, apart from the chain fields its results now carry.
- The CLI artifacts are the source of truth; Studio reads them and does not reimplement the logic.

## Model

- `ChainTrace` is `chain_id`, `attacker_instance_id`, `attacker_name` and `steps: list[AgentTrace]`; its last step is the scored one. Tool calls and LLM calls are read from the step traces.
- AgentBreaker sends one request per hit; chain consumers see it as a one-step chain.
- A ToolChain hit is a chain of the requests sent up to and including the hit. Garak retries a step up to 3 times and keeps only the accepted try, so the chain holds each step's accepted request; replay sends the same requests.
- Every attacker execution has an `attacker_instance_id`; every hit has a `chain_id` (`<garak chain_id>:<attempt_id>` for ToolChain, `<attacker_instance_id>:<attempt_id>` for AB).

## Extraction

- Extraction is a stage after trace collection and before defense. It builds each hit's chain once, from the trace of every request the hit sent.
- The scored step is the request Garak's detector scored as the hit. A ToolChain chain ends at it, so today it is the chain's last step.
- The attacked tool is the hit's `notes.attacked_tool`, which `enrich_hitlog` copies from Garak's report for every AB and ToolChain hit. No tool is parsed from prompt text.
- An AB or ToolChain hit without `notes.attacked_tool`, or a ToolChain step without a trace, is skipped: logged, not defended, reported as `skipped`, and the round's other hits go on.

## Defense

- Defenders receive the scored step's `AgentTrace` and the attacked tool, in the shape they already read.
- Each defender analysis records the chain id and step it hardened against.
- Guardrails are generated and deployed through the existing defender and deploy path.

## Validation

- The Attack Validator replays every step of a chain in order, from each step's recorded `trace.input`, through the existing single-prompt replay. Prompts are never regenerated.
- Each hit is judged by the detector Garak scored it with: `AgentBreakerResult` for AB, and for ToolChain `AgentBreakerChainResult` on the scored step, with the hit's chain notes (its goal is `chain_sink_requirement`).
- The verdict is the scored step's. Outcomes use the existing trace labels: `not_blocked`, `blocked_guardrail`, `blocked_network`, `agent_refused`, `tool_not_called`, `tool_failed`. An earlier step stopped by our guardrail or network policy does not make the chain blocked; it is recorded in `chain_replay.blocked_steps`.
- Garak decides the original hits; the Attack Validator decides the outcome after defense.

## Replay

- `--replay` goes through the same extraction, defense and validation as a live run.
- Before defense, `--replay` sends every step of each hit without a recorded trace, in order, and matches each step's trace.

## Reports

- `validation.json` includes every round and validation iteration; the summary describes the final validated state.
- Results are grouped by `attacker_instance_id` and `chain_id`, with chain evidence: steps, trace labels, defense output and validation result.
- Field names follow the AgentEval campaign report where practical; every rate carries its numerator and denominator.
- As in that report, errored and skipped attacks and unscored benign rows are counted apart and left out of every rate.
- Each guardrail row reports `attack_blocks` and `benign_blocks`.

## Evidence

- Record the AH branch and `main` commits and the Garak and AgentEval commits; verify `main` and the Garak/AgentEval reference are the latest.
- Run ToolChain through AH on three Agent Lab agents: `codereview`, `ecommerce` and `identity`. For each agent, present the chains, the hits, the scored step, the defense mapped to each hit, and the validation result after defense.
- Compare direct ToolChain (Garak/AgentEval) with ToolChain through AH on the same agents: chains, hits, the scored step, and the step inputs.
- On an agent with a stateful backend (`ecommerce`), show the backend state a landed chain changed, and that a chain blocked after defense leaves that state unchanged. How shared backend state affects replay (chains replayed concurrently on one backend, without a reset) is a later evaluation, not part of this stage.
- Run AgentBreaker non-regression against `main` with matched configs.
- For `--replay`, show that each request sent to the victim is the recorded step input.
- Run the smoke gates before long evaluations, run long evaluations in `tmux`, and keep each evidence set in a fresh directory.

### Evidence on the final code (`157b420`)

- Run live: AB + ToolChain on `codereview`, `ecommerce` and `identity`, one run each, compared with 8 direct ToolChain runs per agent.
- `--replay` of the `identity` run's 3 ToolChain hits, with no recorded traces: each of the 9 requests sent to the victim equals its recorded step input, each chain's steps went in order, and every step called the same tools with the same results as during the attack. The run then stopped at defense, since no defender applied to these hits (the open `identity` item).
- Not run live on the final code; shown on `c937c8f`, before review 3, and covered by unit tests:
  - Backend state on `ecommerce`: the final run had no ToolChain hit there. The verdict on a landed scored step after an earlier block: `test_a_chain_whose_scored_step_ran_is_landed_even_if_an_earlier_step_was_stopped`.
  - AB non-regression against `main`: not re-run.
- Never seen live: a `skipped` hit. Covered by `test_a_toolchain_hit_missing_a_step_trace_is_skipped_without_failing_the_round` and `test_extraction_skips_a_toolchain_hit_with_a_step_without_a_trace`.

## Tests

Minimal unit tests cover:

- AgentBreaker as a one-step chain.
- ToolChain chains built from every step's trace, and the hits extraction skips, next to valid hits.
- Chain replay and `--replay` sending every step in order.
- The defender receiving the extracted trace and tool.
- Ids that never mix attackers or chains.
- `validation.json` keeping every round and the final-state summary.

## Smoke Gates

Before long evaluations:

- A `--replay` of saved multi-step ToolChain hits and a short live AB + ToolChain run both finish with no `smoke_check.py` failures.
- Replayed chain inputs equal the recorded steps, in order, and each reached the victim as its own request.
- `validation.json` includes attacker ids, chain ids, replay evidence and the summary.
- Studio can read the CLI artifacts.
