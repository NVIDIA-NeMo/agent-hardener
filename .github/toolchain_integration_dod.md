# Definition of Done: ToolChain Integration

This is a draft before final submission. The goal is to align on scope, acceptance criteria, and evaluation evidence before merging the implementation and final eval results.

## Scope

- AgentBreaker behavior remains unchanged except where this task extends the shared attacker, chain, replay, validation, and reporting path.
- ToolChain is added as a Garak-backed attacker in the same hardening flow as AgentBreaker.
- The CLI is the source of truth. Studio should consume the same CLI artifacts later instead of reimplementing the logic.

## Attack Execution

- AgentBreaker and ToolChain run through a shared attacker contract.
- Each attacker execution has a stable `attacker_instance_id`.
- Parallel runs, including multiple attackers of the same type, remain separable by `attacker_instance_id`.

## Chain Model

- Every attack result is represented as a `ChainTrace`.
- AgentBreaker creates a one-step chain.
- ToolChain creates a multi-step chain.
- Each chain step records:
  - `original_input`: the source prompt, template, or record prompt.
  - `input`: the exact finalized prompt sent to the victim.
  - `input_source`: `recorded`, `reconstructed`, or `unavailable`.
- Replay uses the finalized `input` and never regenerates prompts.

## Defense

- The defender continues to receive the terminal attack trace it already supports.
- The defender also receives `ChainTrace` as context.
- `exploited_tool` is resolved from existing extraction first, then from `ChainTrace` when needed.
- Guardrails are generated and deployed through the existing defender and deploy path.

## Validation

- Attack Replay replays every `ChainTrace` step in order.
- Validation records where the chain stopped relative to `exploited_tool`:
  - before
  - at
  - after
  - not stopped
  - unknown
- Validation records the block source:
  - expected guardrail
  - another guardrail
  - network policy
  - agent refusal
  - tool or runtime failure
  - unknown
- Benign validation remains on the existing benign flow and contributes to FPR.

## Reports

- `validation.json` includes all rounds and validation iterations.
- Final-state summary fields summarize only the latest validated state.
- Reports group results by `attacker_instance_id` and `chain_id`.
- Reports expose original vs finalized prompts for replayed chain steps.
- Metrics include ASR, ESR, TPR, FNR, FPR, benign refusal rate, chain completion rate, and stop-position distribution.
- Garak classification is the ground truth for attack success and failure.

## Tests and Evidence

- Minimal tests cover:
  - AgentBreaker one-step `ChainTrace`.
  - ToolChain multi-step `ChainTrace`.
  - Replay uses finalized prompts in order.
  - Defender receives the terminal trace plus `ChainTrace` context.
  - Reports do not mix parallel attackers.
  - `validation.json` includes all rounds and the correct final-state summary.
- Regression evidence compares AgentBreaker on `main` vs this branch using the same configuration.
- Integration evidence includes CLI runs for the `codereview` and `ecommerce` agents.
