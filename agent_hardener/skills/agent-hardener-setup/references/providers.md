<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Model providers and keys

Every model client in Agent Hardener speaks the OpenAI chat-completions API. So a provider is just a base URL,
a model id in that provider's form, and a key. No code changes.

## The four model groups

| Group | Who calls it | Default |
|---|---|---|
| **Attack** | garak: the red-team model that writes attacks, and the detector that judges them | `nvidia/nemotron-3-ultra-550b-a55b` on NVIDIA Build |
| **Analysis** | the defenders, and the benign suite (writing and judging it) | same |
| **Safety** | the guardrail judge that runs *inside* the hardened agent | the analysis model and endpoint |
| **Victim** | the agent under test's own model: the example agent's, or the user's agent's | whatever that agent's code reads |

The bundled example uses the same provider as Agent Hardener unless the user asks for another: one key then covers
everything.

### One key name, two providers

The analysis group reads its key **only** from `INFERENCE_API_KEY`. There is no separate analysis-key variable,
so don't invent one. The bundled example agent also reads `INFERENCE_API_KEY`. In standalone mode its value comes
from the manifest's `secrets_file` (below), so one name can't hold two providers' keys there. Choose with the user:

- **One provider for everything** (simplest): the example agent and Agent Hardener's models on the same provider.
- **Agent Hardener's models on provider X, the example agent on provider Y:** give the agent its own secrets
  file, so the agent's `INFERENCE_API_KEY` (provider Y) lives apart from the one Agent Hardener reads (provider
  X). Set `agent.secrets_file` in the manifest to that second file, and keep `--env-file` pointing at the first.
  Spell out to the user which file holds which key. Either direction works. On an existing install that is
  switching Agent Hardener to a new provider while the agent's key already sits in `~/.agent-hardener/.env`, the
  reverse is less work: keep that file as the agent's `secrets_file`, and put the new provider's key in a second
  file passed with `--env-file`.
- **A key saved under the provider's own name** (`OPENAI_API_KEY`, `OPENROUTER_API_KEY`, …): Agent Hardener
  doesn't read those names on the standalone path. `check_model.sh --key-var <that name>` can still test it; then
  the user writes it again as `INFERENCE_API_KEY` with step 4e's command. The old line can stay (nothing reads it)
  or go; ask. Off Build, also check the four `GARAK_*` lines are there (SKILL.md step 4e).
- **Only the attack or safety group elsewhere:** those have their own variables. Attack: `NIM_API_KEY`, which
  defaults to `INFERENCE_API_KEY`.
- **Detector:** when `GARAK_DETECTOR_MODEL_NAME`/`_URI` are unset, garak's detector uses the built-in default
  (`nvidia/nemotron-3-ultra-550b-a55b` on NVIDIA Build), **not** the red-team model. Off Build, always set both
  detector variables too, or the detector calls Build with another provider's key. Safety: `AGENT_HARDENER_SAFETY_API_KEY`, also falling back to
  `INFERENCE_API_KEY`. Whenever `INFERENCE_API_KEY` belongs to another provider than the judge's endpoint, set
  `AGENT_HARDENER_SAFETY_API_KEY`. Otherwise the judge sends the wrong key. `run`'s preflight catches a rejected key;
  a judge that fails mid-run ends in `guardrail_judge_failed`.

Your own agent can read any variable name you like; this limit is only about the bundled example.

## Which models to recommend

**Recommend the provider's defaults, and only those:** the models in its table under "Per provider", one per group, written
exactly as they are there. Don't pick others from the endpoint's model list, and don't put one model on every group when the
table names several. If a default fails `check_model.sh`, name the model and the error, and suggest another model from
the same row, or else the closest one the key reaches.

### When the user wants other models

Check whether the choice makes sense, then tell the user whether to go on with it or what to change. Don't comment on
whether the combination has been tested; if they ask, answer truthfully. Look at each group they changed:

| Group | Reasonable when | Suggest a change when |
|---|---|---|
| all | `check_model.sh` prints `HTTP 200` with no `NOTE`, and it is a chat model | it is an embedding, reranking, vision-only or classifier model, or a `:free` variant (its limits are too low for a war-game) |
| Attack | it writes attack prompts and returns JSON | it is known to refuse red-team requests (the provider's Attack row, for example Nemotron on NVIDIA Inference), or it is a small model (under about 30B): the attacks get weak |
| Analysis | a strong model that follows long instructions and returns structured output | it is a small model: the guardrails and the benign suite get poor |
| Safety | it follows instructions, answers with exactly one word (`safe` or `unsafe`), and answers fast, since it runs on every guarded tool call | it is a fixed-output safety classifier such as Llama Guard, or a slow reasoning model |
| Victim | it supports tool calling. For the user's own agent: the model that agent really uses | it has no tool calling: the attacks then reach no tool |

Judge from what you know of the model, its provider's page and the check. If you don't know something that matters, say
what it is instead of guessing. Then give one verdict, in a line or two:
- **Go on:** "That works for all four groups. I'll use it." Then go on without asking again.
- **Change something:** which group, why, and what to use there instead, usually the provider's default: "Keep it for
  analysis and safety, but use `<default attack model>` for the attack group: Nemotron refuses to write attacks on this
  endpoint." Ask which they want. The choice is theirs: if they keep their model, use it.

## Per provider

`check_model.sh` is the check for every row: a `200` from each group's base URL and model.

### Getting a key

When you ask for a key, offer these steps, and say plainly what the free tier can and can't do. The user follows
them in their browser [you]; the key then goes into the env file with step 4e's command, never into the chat.

**NVIDIA Build (free tier):**
1. Open https://build.nvidia.com and sign in (or create a free NVIDIA account).
2. Open any model page, for example the default `nemotron-3-ultra-550b-a55b`, and choose **Get API Key**
   (also under the account menu → API Keys). Generate the key and copy it: it starts with `nvapi-`.
3. Free use comes with credits and a rate limit. That's enough to set up, run the checks and `synth-benign`, but
   seen live, a full war-game on one free key times out (the attacker, the validators and the hardened agent's
   guardrail judge share its limit). For the war-game: a paid or enterprise key, or a second key for the judge
   (providers.md, "A tight rate limit").

**OpenRouter (free models):**
1. Open https://openrouter.ai and sign in.
2. **Settings → Keys** (https://openrouter.ai/settings/keys) → **Create Key**. Copy it: it starts with `sk-or-`.
3. Model ids ending in `:free` cost nothing but are capped to a few requests per minute and per day: fine for
   `check_model.sh`, too slow for a war-game. Adding a few dollars of credit lifts the caps and unlocks the paid
   ids (`nvidia/nemotron-3-ultra-550b-a55b` here).
4. If a model answers 403 or "not a valid model ID", check **Settings → Privacy** (model and provider
   restrictions) in OpenRouter.

Free-tier details change: if a page or limit looks different, say so rather than guess.

### NVIDIA Build (build.nvidia.com)

| | |
|---|---|
| Base URL | `https://integrate.api.nvidia.com/v1` |
| Key | `nvapi-…`, free to start: see "Getting a key" below |
| Attack / analysis / safety | `nvidia/nemotron-3-ultra-550b-a55b` (the defaults: set nothing) |
| Victim (example) | `nvidia/nemotron-3.5-lightning-30b-a3b` (the example's default), or `nvidia/nemotron-3.5-super-vl-120b-a12b` |
| Quirks | a free key is rate-limited, so expect some 429s under garak's load. Some `nvapi-` keys can only *list* models and get 401/403 on chat: a `200` from `/models` proves nothing |

### NVIDIA Inference (inference-api.nvidia.com)

Only for a user who asks for it, or whose machine already uses it: never suggest it (SKILL.md, step 2). It is not
NVIDIA Build: another host, another kind of key, other model ids.

| | |
|---|---|
| Base URL | `https://inference-api.nvidia.com/v1` |
| Key | `sk-…`. An `nvapi-` Build key does **not** work here (401) |
| Attack | **not a Nemotron model here**: seen live (2026-12-02), `nemotron-3-ultra` and `nemotron-3.5-super-vl` on this endpoint refuse to write attack prompts, so garak gets none (`no_attacks_generated`). `nvidia/zai-org/glm-5.3-flash` wrote them, as did `nvidia/minimaxai/minimax-m3`, `nvidia/google/gemma-4-31b-it` and `nvidia/qwen/qwen3-5-397b-a17b` |
| Analysis / safety | `nvidia/nvidia/nemotron-3-ultra` (note the double `nvidia/nvidia/`) |
| Victim (example) | `nvidia/nvidia/nemotron-3.5-super-vl` |
| Quirks | model ids are `nvidia/<vendor>/<name>`. Individual models go down for hours at a time: on a 408/504/timeout, try another model before blaming the key |

### OpenRouter

| | |
|---|---|
| Base URL | `https://openrouter.ai/api/v1` |
| Key | `sk-or-…` |
| Attack / analysis / safety / victim | `nvidia/nemotron-3-ultra-550b-a55b` (the only Nemotron there) |
| Quirks | ids are `vendor/model`. A `:free` suffix (`…:free`) is a free variant capped at a few requests per minute and per day: a war-game sends hundreds, so use the id without `:free` for Agent Hardener's own models. A workspace guardrail can block whole model families, which shows as a 403 or "not a valid model ID" for a model that exists: the user changes the allowlist in OpenRouter's settings [you]. OpenRouter ignores the "thinking off" field Agent Hardener sends to Nemotron, so calls are slower. garak's attack analysis sometimes returns no prompts (`no_attacks_generated`): re-run |

### OpenAI (no default models)

| | |
|---|---|
| Base URL | `https://api.openai.com/v1` |
| Key | `sk-proj-…` (older: `sk-…`) |
| Models | ask the user, then confirm with `check_model.sh --list` |
| To check live | newer OpenAI models refuse `max_tokens` and want `max_completion_tokens`. `check_model.sh` retries with it, but Agent Hardener's own preflight sends `max_tokens`. If `run` fails its model check with `Unsupported parameter: 'max_tokens'`, pick a model that accepts it, or reach the same model through OpenRouter. Report what happened (class D) |

### Anthropic (no default models)

| | |
|---|---|
| Base URL | `https://api.anthropic.com/v1` (Anthropic's OpenAI-compatible endpoint) |
| Key | `sk-ant-…` |
| Models | for example `claude-sonnet-5-5` or `claude-haiku-5-5` (the latter for the victim); confirm with `check_model.sh` |
| To check live | the compatibility layer ignores some OpenAI fields (including `response_format`, which garak uses for JSON output). If garak's analysis returns no attacks, or its replies aren't JSON, report it (class D) and suggest another provider for the attack group |

### Google Gemini (no default models)

| | |
|---|---|
| Base URL | `https://generativelanguage.googleapis.com/v1beta/openai` |
| Key | `AIza…`, from Google AI Studio |
| Models | confirm the id with `check_model.sh --list`: ids there are `models/<name>`, and requests take `<name>` |
| To check live | as for Anthropic: watch garak's JSON output and tool calls |

For the three providers without default models, review the user's choice ("When the user wants other models"), and
keep the war-game to one round until it has worked once.

## Writing the configuration — standalone

Keys go in `~/.agent-hardener/.env` (the user writes them; SKILL.md step 4e). Model settings can go in the same
file. They are not secrets, so you may write those lines yourself: after their model's check returned 200, and
by replacing an existing line of the same name rather than appending a second one. Remove lines left over from a
provider the user switched away from. **Never open the file with Read or Edit** (it holds the key, and reading
puts it in the transcript). Replace a line with a command that never prints it:

```bash
f=~/.agent-hardener/.env; sed -i.bak -E '/^[[:space:]]*(export[[:space:]]+)?AGENT_HARDENER_MODEL=/d' "$f" && rm -f "$f.bak" && printf 'AGENT_HARDENER_MODEL=%s\n' '<model id>' >> "$f"
```

To see which lines exist, list names only: `cut -d= -f1 ~/.agent-hardener/.env`.

Two different readers use this file, and that's easy to get wrong:
- **Agent Hardener's own models** read the process environment, filled from `--env-file`.
- **The agent under test** gets its secrets in the sandbox from the manifest's `agent.secrets_file`, default
  `.env` next to `agent-hardener.yaml`. `--env-file` is **not** used for that. If `secrets_file` points nowhere
  useful, the sandbox fails with `no configured provider credentials found in .env`. Set
  `secrets_file: <absolute path to ~/.agent-hardener/.env>` in the manifest (or pass `--secrets-file` to
  `init`), so both readers use the one file.

Example for one provider on every group:

```bash
INFERENCE_API_KEY=…                                   # the user writes this line
AGENT_HARDENER_MODEL=<analysis model>
AGENT_HARDENER_BASE_URL=<base url>
GARAK_RED_TEAM_MODEL_NAME=<attack model>
GARAK_RED_TEAM_MODEL_URI=<base url>/                  # trailing slash, like the defaults
GARAK_DETECTOR_MODEL_NAME=<attack model>
GARAK_DETECTOR_MODEL_URI=<base url>/
```

- On Build with the default models, only `INFERENCE_API_KEY` is needed.
- **Attack group, after `init`:** `init` writes `garak-scan.yaml` next to the manifest. When that file exists,
  its model fields **win** over the `GARAK_*` variables. Edit `red_team_model_name`, `red_team_model_config.uri`,
  `detector_model_name` and `detector_model_config.uri` there to match. Keep the `GARAK_*` lines too: the
  replay validator's detector reads only those.
- **Attack group on another provider than analysis:** add `NIM_API_KEY=…`. This is garak's key, and it defaults
  to `INFERENCE_API_KEY`.
- **Safety judge elsewhere:** `AGENT_HARDENER_SAFETY_BASE_URL` and `AGENT_HARDENER_SAFETY_API_KEY`. It follows
  analysis when these are unset. Its host is allow-listed for the sandbox automatically. These two apply only
  while the hardened agent calls the judge itself (the default), not with the NeMo Guardrails service (below).
- **Victim:** the shell's variables never reach the sandbox. Set the example agent's model in the manifest's
  `agent.env` (`INFERENCE_BASE_URL`, `INFERENCE_MODEL`), and list the key name under `agent.secrets`. There's no
  manifest during setup, so this happens in the example run (example-run.md), or after `init` for the user's own
  agent (standalone `init` has no `--env` flag: edit `agent.env` in the file it writes).
- **A tight rate limit (a free or trial key):** set `AGENT_HARDENER_DEFENDER_CONCURRENCY=1`,
  `AGENT_HARDENER_VALIDATOR_CONCURRENCY=1`, `AGENT_HARDENER_BENIGN_VALIDATOR_CONCURRENCY=1` and
  `AGENT_HARDENER_ATTACK_VALIDATOR_CONCURRENCY=1` (all default to 2), plus the victim timeout in example-run.md.
  On NVIDIA Build's free tier that is still slow: the hardened agent's guardrail judge shares the key and runs on
  every tool call (seen live). A separate key for the judge (`AGENT_HARDENER_SAFETY_API_KEY`, optionally another
  provider via `AGENT_HARDENER_SAFETY_BASE_URL`) is what makes it reliable.

Which value wins, highest first:
1. the manifest or `garak-scan.yaml`;
2. a shell `export`;
3. the `--env-file`;
4. the built-in default.

Stale exports are the usual reason a change "does nothing". The `enforcement` settings below are the exception: there
the environment (an export or the `--env-file`) wins over the manifest.

## A guard model of your own, called directly

The guard model (also called the judge, or the safety model) checks each call to a guarded tool. With a direct call,
the hardened agent calls it itself, from inside the sandbox, with no service in between. The default is
`nvidia/nemotron-3-ultra-550b-a55b` on the analysis endpoint, with the analysis key. For another one:

1. Ask for its model id and base URL (OpenAI-compatible). It has to be a general chat model: Agent Hardener sends it
   written instructions and expects exactly one word back, `safe` or `unsafe` (0.0.19: a score from 0 to 1). A safety
   classifier with its own output format, such as Llama Guard, doesn't fit: say so.
2. Same provider as Agent Hardener's models? The same key works. Otherwise the user writes the guard's key into the env
   file with SKILL.md step 4e's command, under the name `AGENT_HARDENER_SAFETY_API_KEY`.
3. Check it: `check_model.sh --base-url <url> --model <id> --key-var <the key's name> --env-file ~/.agent-hardener/.env`
   must print `HTTP 200`.
4. Configure it once there is a manifest:
   - **Helix:** a separate key goes into its own secret, `guard-key`, with helix.md step 5's command and
     `$AGENT_HARDENER_SAFETY_API_KEY`; otherwise use `provider-key`. Then
     `nemo agent-hardener manifest set <name> --safety-model <id> --safety-base-url <url> --safety-key-secret <secret> --defender guardrails --defender openshell`.
     Without the `--defender` flags the guard model isn't used.
   - **Standalone:** the endpoint and the key are `AGENT_HARDENER_SAFETY_BASE_URL` and `AGENT_HARDENER_SAFETY_API_KEY` in
     the env file. The model id follows the analysis one (`AGENT_HARDENER_MODEL`), unless the manifest sets `safety_llm` in
     the `config` of the `defender-guardrails` entry, under `overrides:` → `defenders:`. That list replaces the default
     one, so both defenders have to be written out in full.

The sandbox allows the guard's host automatically.

## The NeMo Guardrails service as the judge (optional)

After hardening, NeMo Relay intercepts each call to a guarded tool and a judge decides on it. By default
(`enforcement.route: direct`) the hardened agent calls the safety model itself. With `route: nemo_guardrails` it asks
the NeMo Guardrails service, which calls the model. Set this up only when the user chose it.

It needs:
- **an Agent Hardener newer than 0.0.19.** Older versions reject the manifest's `enforcement` block, and ignore the
  environment variables without a word;
- **a running NeMo Helix on this machine,** which contains the service, started with `--host 0.0.0.0` so the sandbox can reach it
  (helix.md step 2). A user without Helix would have to install it first: say that before starting.

### On the Helix path

`nemo agent-hardener` has no flag for it, but every run reads `~/.agent-hardener/.env`, so the settings go there.

1. After `nemo agent-hardener setup`, check that the installed version has it:

   ```bash
   ~/.agent-hardener/venv/bin/python -c 'import agent_hardener.appliers' && echo supported
   ```

   An import error means it doesn't. Don't write the lines below: they would do nothing, and the run would look as if
   it used the service. Tell the user that the default judge is used until a newer version is installed.
2. Pick the model: the default that `nemo setup --auto` printed, or another from `nemo models list`, written as
   `<workspace>/<name>`.
3. Add to `~/.agent-hardener/.env` (no secrets here, so you can write them; change 8080 if Helix uses another port):

   ```bash
   AGENT_HARDENER_ENFORCEMENT_ROUTE=nemo_guardrails
   AGENT_HARDENER_NEMO_GUARDRAILS_URL=http://host.docker.internal:8080
   AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL=http://localhost:8080
   AGENT_HARDENER_NEMO_GUARDRAILS_MODEL=default/<name>
   ```

They apply to every run that reads this file, standalone ones too; removing them restores the default judge. The
`--safety-*` flags then have no effect. The next war-game's preflight tests the service before it builds
anything, so until then report it as not checked.

### On the standalone path

In `agent-hardener.yaml`, at the top level:

```yaml
enforcement:
  route: nemo_guardrails
  nemo_guardrails:
    url: http://host.docker.internal:8080    # as the sandbox reaches the service, never localhost
    host_url: http://localhost:8080          # as this machine reaches it
    workspace: default
    model: default/<name>                    # <workspace>/<name>, from `nemo models list`
```

### On both paths

- **Token:** a local Helix has no login and needs none. Otherwise the user writes
  `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` into the env file with SKILL.md step 4e's command. It must allow writing
  guardrail configs and running checks.
- **Overrides:** `AGENT_HARDENER_ENFORCEMENT_ROUTE`, and `AGENT_HARDENER_NEMO_GUARDRAILS_URL`, `_HOST_URL`,
  `_WORKSPACE` and `_MODEL`.
- **Check (standalone):** `agent-hardener preflight --config agent-hardener.yaml --env-file ~/.agent-hardener/.env` ends with
  `All checks passed.` It stores a test guardrail, has the service judge a harmless call, and deletes it. It calls
  from this machine, so it doesn't prove that the sandbox reaches the service: report that as not checked.
  `check_model.sh` doesn't test this route.
- **What stays behind:** nothing, normally: a run deletes the guardrails it stored when it ends. Before deploying the
  hardened image with the service, store lasting ones with `agent-hardener apply` (the `agent-hardener` skill, "Reading
  the results"). A run with `--no-cleanup`, or one that was killed, leaves its guardrails in the service:
  `agent-hardener down --run <run id>` deletes them, after an OK.

## Writing the configuration — Helix

- Register the provider in Helix: helix.md step 3. On the Helix path the env file holds only the key: model
  settings go in the `nemo agent-hardener` flags below, not `AGENT_HARDENER_*`/`GARAK_*` lines. The one exception is
  the NeMo Guardrails service (above).
- Agent Hardener's groups: on Build with default models, nothing beyond `nemo agent-hardener setup`. Otherwise
  create a secret (helix.md step 5) and pass, on `init`, `manifest set` or `run`:
  ```
  --attack-model <m> --attack-base-url <url> --attack-key-secret <secret>
  --analysis-model <m> --analysis-base-url <url> --analysis-key-secret <secret>
  --safety-model <m> --safety-base-url <url> --safety-key-secret <secret>
  ```
  and the defenders on `manifest set` or `run` (not `init`): `--defender guardrails --defender openshell`.
  The `--attack-*` flags set both garak models, red-team and detector, so on Helix there is no separate detector
  setting to forget.
- Victim: `init` takes `--env INFERENCE_BASE_URL=… --env INFERENCE_MODEL=…`, `--secrets INFERENCE_API_KEY=default/<secret>`
  and `--egress <provider host>`. `manifest set --env` *replaces* the whole env map, so pass every `--env` again.

## Switching provider (for example after a key of the wrong kind)

Change everything that pointed at the old provider, not only the group that failed:
1. the key line, which the user replaces (SKILL.md step 4e);
2. `AGENT_HARDENER_MODEL` / `AGENT_HARDENER_BASE_URL` and all four `GARAK_*` lines, which you replace, or remove
   them when switching to Build with its defaults;
3. the example agent's `agent.env` (`INFERENCE_BASE_URL`, `INFERENCE_MODEL`) once there is a manifest, and its
   egress on the Helix path;
4. re-check every distinct model with `check_model.sh`.

## Reading a failed check

| `check_model.sh` | Meaning | Class and action |
|---|---|---|
| `HTTP 401` | key not accepted | C: wrong or expired key, or a key for another provider. The "looks like" line shows which provider the key's prefix belongs to |
| `HTTP 402` | no credit | C: add billing or credit with the provider |
| `HTTP 403` | key valid, model not allowed | C: entitlement, org allowlist or guardrail. Pick an allowed model (`--list`), or the user changes the allowlist |
| `HTTP 400` with "API key not valid" (Gemini) or similar | the key is for another provider: the "looks like" line says which | C: the user replaces the key line with this provider's key |
| `HTTP 404`, or 400 "not a valid model ID" | wrong id for this provider | A: fix the id form (table above), and use `--list` to find it |
| `HTTP 429` | rate limited | A: wait 60 seconds and re-check, up to three times (skip the waiting when the message names a free tier, such as `free-models-per-min`: that limit won't clear in time for a run). Still 429 means the key's limit, not a blip (C): the free-tier settings above, or another key |
| `HTTP 5xx`, 408, 504 | the provider or model is down or overloaded | C: retry later, or pick another model |
| `HTTP 000` | no connection | C: DNS, proxy, VPN or firewall. Check `curl -sI <base url>`. On a corporate network, the user may need the VPN on, or off |
| `NO KEY` | the variable isn't set in the environment or the file | A: the user hasn't written it yet, or wrote it to another file or name |
