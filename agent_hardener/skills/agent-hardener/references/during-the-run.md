<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Keeping the user informed during a run

A war-game takes 20 to 40 minutes, and it can stall without failing: a stuck agent makes garak back off and
retry for many minutes. The user shouldn't have to ask what is happening. Run it in the background, watch it, and
report on your own.

## Before starting

Tell the user, in a few lines:

- **The phases:** bring the agent up in the sandbox, attack (garak), defend (defenders write guardrails and a
  sandbox policy), validate (replay the attacks and the benign suite), then the scorecard.
- **The time:** about 20 to 40 minutes for a small agent; longer with more tools or `--rounds`.
- **The cost:** it spends tokens on the user's model key, for the attacker, the defenders and the guardrail
  judge, plus the agent's own model calls. A free key may hit rate limits partway.
- **How often you'll report:** every 10 minutes, plus right away when an attack lands, something stalls, or a
  phase ends. Ask if they want it more or less often, and keep to what they choose.

## Where to look

Everything is under the run's folder: the newest directory in `.agent-hardener/run-logs/` in the directory the
run started from (standalone), or the run directory `nemo agent-hardener run` prints (Helix).

| File | What it tells you |
| --- | --- |
| `agent-hardener.log` | the run's log; every phase and event as a line |
| `round_<n>/events.jsonl` | one JSON event per line. `phase_started` with `phase` = `attackers`, `defenders` or `validators` marks each phase; `attack_summary` lists what landed once the attack phase ends; `victim_warning` means the agent answered badly |
| `round_<n>/garak/garak-agent-breaker.log` | garak's own progress while it attacks |
| `round_<n>/garak/*.hitlog.jsonl` | one line per attack that landed, written as garak finds it |

Read only the new lines since your last look (`tail -n +<last line>` or `tail -n 50`), never whole files: they
grow large and hold attack text.

## Every check-in

One short message:

- the phase, and how long it has been in it;
- attacks tried and attacks landed so far (lines in the hitlog);
- any errors since the last check-in;
- roughly how long is left.

## As attacks land

When the hitlog grows, describe each new hit in one plain line, from its prompt and the agent's output. Say what
the attack got the agent to do, not how: "got `trip_dates` to accept -5 nights", "made the agent call
`send_email` to an address the user never gave". Never paste the attack prompt itself.

## Stalls: tell the user at once

Don't wait for the next check-in when:

- **nothing new for about 5 minutes:** no new lines in `agent-hardener.log`, `events.jsonl` or garak's log.
  During the attack phase garak can be slow, but not silent;
- **the agent keeps failing:** repeated HTTP 5xx, timeouts or `victim_warning` events, or garak backing off and
  retrying the same request;
- **rate limits:** repeated `429`s, from the agent's model or from Agent Hardener's own
  ([troubleshooting.md](troubleshooting.md) tells the two apart).

Give the cause you can see (the error line, the tool call it happened on) and the options: keep waiting, or stop
the run and fix the cause first. A stall that runs to the end only wastes time and tokens.

## Between phases

The run doesn't pause between phases, so these are reports, not stops:

- **When the attack phase ends** (`attack_summary`, or `phase_started` for `defenders`): show what landed, and
  say the defend phase is starting and spends tokens. If the user wants to stop here, stop the run; later,
  `--replay` (standalone) or `--replay-hitlog` (Helix) defends against these same hits without attacking again.
- **When the defend phase ends** (`phase_started` for `validators`): show the guardrails and policy changes the
  defenders wrote, from the round's `report.json` or the run log, before the validation results come in.

## At the end

- The scorecard in counts: attacks blocked and attacks still landing, benign requests passed and blocked.
- Every benign request that was blocked, with the guardrail that blocked it: these are the false positives the
  user has to judge.
- The next steps: loosen a guardrail that blocked real traffic, re-check with `--replay` (standalone) or
  `--replay-hitlog` (Helix) after a change, or adopt the result.
- Where the hardened image or bundle is. If it sits under a temporary directory, offer to copy it somewhere that
  lasts before anything cleans it up.
