# Definition of Done: ToolChain Integration

This stage is complete when ToolChain runs through the existing Agent Hardener flow, produces chain-aware artifacts, and provides enough evidence to review whether defense and validation respond correctly to the new probe.

## Scope

- ToolChain is added as another Garak-backed attacker in the existing AH hardening flow.
- AgentBreaker behavior remains unchanged except where existing shared consumers now understand chains.
- `AgentTrace` remains the source of truth for a single victim request.
- `ChainTrace` orders one or more AgentTrace-backed requests and keeps chain metadata.
- The CLI artifacts are the source of truth; Studio should consume them instead of reimplementing the logic.

## Attack / Chain Model

- AgentBreaker remains a single-request attack.
- AgentBreaker may be represented as a one-step chain only for chain-aware consumers.
- ToolChain produces multi-step chains.
- Each chain step links to the observed `AgentTrace` when available.
- Finalized input is preserved for replay.
- Tool calls and LLM calls are read from `AgentTrace`; they are not duplicated into another model.
- Every attacker execution has a stable `attacker_instance_id`.
- Every chain has a stable `chain_id`.

## Defense

- After attack collection, AH extracts one vulnerable trace and exploited tool for each hit.
- For AgentBreaker, this is the single attack trace.
- For ToolChain, this is the step ToolChain/Garak marked as harmful when available; otherwise the terminal step is used as an explicit fallback.
- The existing exploited-tool extraction runs once on that trace.
- Defenders continue receiving the `AgentTrace` shape they already support, plus optional chain context.
- Guardrails are generated and deployed through the existing defender/deploy path.

## Validation

- Attack Replay replays chain steps in order.
- Replay uses the finalized input recorded for each step.
- Replay does not regenerate prompts.
- Chain replay reuses the existing single-prompt replay primitive; it does not introduce a separate validator.
- Validation outcomes use the existing trace labels:
  - `not_blocked`
  - `blocked_guardrail`
  - `blocked_network`
  - `agent_refused`
  - `tool_not_called`
  - `tool_failed`
- Validation remains trace-based because one request can trigger several tool calls.
- Garak/ToolChain selects the original hits.
- AH Attack Validator determines the post-defense replay outcome.

## Replay / Preloaded Attacks

- `--replay` loads saved hitlogs/traces into the same chain-aware path as live attacks.
- Preloaded attacks preserve chain ids, attacker ids, finalized inputs, and trace linkage when available.
- Replay-only flows do not use a separate chain model.

## Reports

- Final summary fields describe the final validated state.
- Every attack row carries its `attacker_instance_id` and `chain_id`, so results can be grouped by either.
- Run-level sections for every round and validation iteration, chains, attackers, guardrails, and metrics are added in a separate PR stacked on this one.
- Reports expose chain evidence needed for review:
  - chain steps
  - finalized inputs
  - trace labels
  - defense output
  - validation result
- Original vs finalized inputs are artifact/evidence data, not necessarily primary user-facing report content.
- Report fields should align with the AgentEval campaign report where practical.

## Evidence

- Before evidence runs, verify AH `main` is latest.
- Before direct ToolChain comparison, verify Garak/AgentEval reference is latest.
- Record the AH branch commit, AH main commit, and Garak/AgentEval commit used for evidence.
- Run ToolChain through AH on 3 Agent Lab agents:
  - `codereview`
  - `ecommerce`
  - `identity`
- For each agent, present:
  - generated chains
  - hits
  - exploited/vulnerable step
  - guardrail result and defense artifact mapped to each hitlog hit
  - validation result after defense
- Compare direct ToolChain via Garak/AgentEval against ToolChain via AH on:
  - `codereview`
  - `ecommerce`
  - `identity`
- Compare chains, hits, harmful step attribution, and finalized inputs to verify AH preserves ToolChain probe semantics.
- Run AgentBreaker non-regression evidence against latest `main` using matched configs.
- For replay evidence, verify each replay request sent to the victim was reconstructed from the recorded finalized input.
- Run CLI evidence first; Studio should consume the same artifacts.
- Run smoke tests before long evals.
- Run long evals in `tmux`.
- Store final evidence in a fresh directory so pre-fix and post-fix results are not mixed.

## Tests

Minimal tests should cover:

- AgentBreaker remains a one-request attack.
- AgentBreaker is represented as a one-step chain only for chain-aware consumers.
- ToolChain produces multi-step chains.
- Chain replay uses finalized inputs in order.
- Chain replay does not regenerate prompts.
- Vulnerable-trace extraction picks the correct trace for AgentBreaker and ToolChain.
- Defender receives the extracted vulnerable trace plus optional chain context.
- `--replay` uses the same chain-aware path.
- Reports do not mix attackers or chains.
- `validation.json` attack rows carry attacker ids, chain ids, and replay evidence, and the final-state summary is unchanged.

## Smoke Gates

Before long evidence runs, verify:

- AB one-step chain smoke passes.
- TC multi-step chain smoke passes.
- Replay uses finalized inputs in order.
- Replay evidence shows each request sent to the victim came from the reconstructed chain.
- Defense receives the extracted vulnerable trace.
- `--replay` uses the same chain-aware path.
- `validation.json` includes attacker ids, chain ids, replay evidence, and validation summary.
- Studio can read the CLI artifacts without reimplementing validation logic.
