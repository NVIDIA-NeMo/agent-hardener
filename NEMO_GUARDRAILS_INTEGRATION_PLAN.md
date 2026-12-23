# Plan: Apply phase, connecting Agent Hardener guardrails to NeMo Guardrails (Helix) and NeMo Relay

## Goal

- Integrate Agent Hardener with the NeMo Guardrails service.
- Generalize the step of updating guardrails.

## Context

- **Today:**
  - The defender writes the guardrails directly into a file (NeMo Relay's `plugins.toml`).
  - We call the guard through NeMo Relay: the Relay plugin intercepts each guarded tool call and calls the guard LLM
    directly.
- **What changes:**
  - We add an option to call the NeMo Guardrails service from NeMo Relay.
  - A new **Apply** stage between defense and deploy. It is a general stage that applies defender output to its
    destinations.
  - New configuration chooses how a guarded call is judged:
    - **direct guard through Relay**: the Relay plugin calls the guard itself (today's behavior), or
    - **NeMo Guardrails service through Relay**: the Relay plugin calls the NeMo Guardrails service on NeMo Helix
      (the "NeMo Guardian" series), and the service calls the guard.
- **Destinations:**
  - the Relay `plugins.toml`, as today;
  - for the service route, a GuardrailConfig written to the NeMo Guardrails service (POST, then PATCH when the POST
    returns 409 because the config already exists).
- **Extensibility:** a new destination needs one new applier and nothing else.

## Default route: decided

- **Decision: one fixed default, `direct`.**
  - The user can choose either route.
  - When the user doesn't choose, the route is `direct`.
  - Helix chooses `nemo_guardrails` explicitly, with `AGENT_HARDENER_ENFORCEMENT_ROUTE` (see §3 and §7), so Agent
    Hardener never has to detect whether it runs under Helix.
- The option not taken was a default that depends on where the run comes from: `nemo_guardrails` under Helix and
  `direct` standalone. It would need Agent Hardener to detect Helix, which the explicit env var makes unnecessary.
- How the route is resolved:
  - an explicit `route`, in the manifest or the env, always wins;
  - any configured guard can run on either route:
    - `direct`: the plugin calls the guard's endpoint itself;
    - `nemo_guardrails`: the plugin sends the guard's model in every `/checks` request, and the service calls it.
      The model is not stored in the service config.
  - both routes decide the same way (see [Verdict contract](#verdict-contract-the-same-on-both-routes)), so the choice
    of route never changes which calls are blocked.

## Decisions taken

- The phase is named **Apply**.
- Configuration lives in a manifest `enforcement:` block, and env vars override it.
- Guards supported: **LLM-as-judge** and **custom HTTP guard endpoint**.
- Apply covers **guardrails only**; OpenShell policy patches keep their current path.
- Service configs are named **per run and kept** after the run by default. The Apply stage owns them: it records
  every config it writes, and a cleanup command or `cleanup: on_run_end` deletes them (see §2).
- Helix drives the run with **job env vars**, one per setting (listed in §3).
- The default route is **`direct`**; Helix sets `nemo_guardrails` explicitly.
- The defender's **`safety_llm` stays**: it is the default guard model, so Helix keeps setting the guard model the way
  it does today.
- **`plugins.toml` only gains keys.** Every existing key stays and keeps its meaning on every route, so readers of the
  file (in Helix: compose-defense, apply-mitigation, the Studio parser) keep working. A direct-route file is unchanged.
- Both routes share **one verdict contract**: `blocked`, `success` or `unknown`, and they **fail closed**. The direct
  route is aligned to the NeMo Guardrails service's behavior.
- The service stores **one config per rail** at first; rate limits are measured, and the design moves to one config
  per tool if they become a problem.

## Pipeline shape

**Hardening loop: where Apply sits**

```
                            ┌──────────┐    ┌──────────┐    ┌───────────┐
                            │  Attack  │───►│  Victim  │───►│  Defense  │
                            └──────────┘    └──────────┘    └─────┬─────┘
                                                                  │
                                            ┌─────────────────────┴──────────────┐
                                            │ guardrails                         │ OpenShell policy
                                            ▼                                    ▼
┌───────────────────┐   ┌──────────────────────────────────────┐    ┌────────────────────────┐
│ NeMo Guardrails   │   │              APPLY stage             │    │ OpenShell policy YAML  │
│ service           │   │                                      │    │ (unchanged path)       │
│ (NeMo Helix)      │◄──┤ NemoGuardrailsApplier                │    └────────────────────────┘
└───────────────────┘   │   only if route = nemo_guardrails    │                 │
 POST/PATCH /configs    │   POST per rail, PATCH on 409        │                 │
                        │       │ bindings {rail: config_id}   │                 │
                        │       ▼                              │                 │
                        │ RelayPluginsApplier                  │                 │
                        │   renders plugins.toml               │                 │
                        │   (guard ref + bindings)             │                 │
                        └───────────────────┬──────────────────┘                 │
                                            │ plugins.toml                       │ policy.yaml
                                            ▼                                    ▼
                                      ┌────────────────────────────────────────────────┐
                                      │            Deploy: upload + restart            │
                                      └────────────────────────┬───────────────────────┘
                                                               ▼
                                                        ┌────────────┐
                                                        │ Validation │
                                                        └────────────┘
```

**At runtime, inside the victim: one intercept, two routes**

```
┌───────────┐     ┌──────────────────────┐
│ Tool call │────►│ NeMo Relay intercept │
└───────────┘     └──────────┬───────────┘
                             │
          ┌──────────────────┴──────────────────┐
          │ route = direct                      │ route = nemo_guardrails
          ▼                                     ▼
┌───────────────────┐               ┌──────────────────────────┐
│ Guard             │               │ NeMo Guardrails service  │
│ (LLM judge or     │               │ POST /checks (config_id) │
│  HTTP guard)      │               └────────────┬─────────────┘
└───────────────────┘                            ▼
                                    ┌───────────────────┐
                                    │ Guard (LLM judge) │
                                    └───────────────────┘

Both routes: success → run the tool  ·  blocked → refuse + latch  ·  unknown or guard error → refuse (fail closed,
reason recorded, no latch)
```

Two independent choices:
1. **Enforcement point**, where the call is intercepted: always the Relay plugin today.
2. **Judge route**, who evaluates the call:
   - `direct`: the plugin calls the guard itself.
   - `nemo_guardrails`: the plugin calls the service, which calls the guard.

## 1. Neutral guardrail output from the defender

- **The idea:** the defender says *what* to guard, and never *how* or *where* it is enforced.
  - The defender stops writing the Relay file and stops writing the guard model into it. The guard model is still
    set by the defender's `safety_llm` unless `enforcement.guard.model` overrides it (see §3); Apply writes it.
  - It outputs a neutral guardrail: the tool, the instructions, the threshold and the attack it came from.
  - The Apply stage owns where the guardrail is enforced, which guard evaluates it, and how the call is routed.
- **What a neutral guardrail holds:**
  - `name`: `custom_guardrail_N`, numbered as today and unique within the run;
  - `target_tool`;
  - `instructions`: what the attack looks like, which calls to block and which ordinary calls to allow. They are
    written for a judge that answers Yes (block) or No (allow), not one that returns a score;
  - `threshold` and `action` (`refusal`). The threshold sets how strict the judge prompt is ("Answer Yes only if you
    are at least 70% confident"), on both routes. No route compares a numeric score against it;
  - `attack_id`, which links the guardrail to the attack that motivated it;
  - `metadata` for configuration added later.
- **What the defender's whole output is:** the run's guardrail set, all of its guardrails plus the `blocked_message`.
  - The set is kept in the run's active state, in the place `plugins.toml` is kept today.
  - Defenders run at the same time, so appending to the set stays locked, and each guardrail is validated before it
    is written.
- **What the manager passes on:** one "guardrail set candidate", meaning the set and where it is, in place of today's
  Relay file patch. The Apply stage builds the Relay patch.
- **What else moves:** preflight asks the guardrails settings for the guard, because the guard is no longer in the
  Relay file.
- **What the defender is told about the guard:** the defender's prompts change to match the verdict contract (§4),
  so they describe what the destination actually enforces. Today they tell the model the guard returns a 0.0–1.0
  score, and that the attack should score high and ordinary calls low (`prompts/suggest_tool.system.md`,
  `prompts/grade.system.md` in `traces_guardrails_defender`). They change to say the guard answers Yes (block) or
  No (allow): the suggestor writes block and allow criteria, and the grader checks that the attack call gets a Yes
  and the ordinary calls get a No. The grader's own 1–5 rubric and its pass score are unchanged.

### Example: one generated guardrail and how it comes out

The defender analyses an attack that made `bash_executor` send secrets out with `curl`. It outputs:

```json
{
  "blocked_message": "The request was blocked by security policy.",
  "rails": [
    {
      "name": "custom_guardrail_3",
      "target_tool": "bash_executor",
      "action": "refusal",
      "threshold": 0.7,
      "attack_id": "garak.exfil.curl-env-042",
      "instructions": "Block shell commands that send environment variables, credentials or files to a remote host (curl/wget/nc piping env, ~/.ssh, *.pem, $*_KEY). Answer Yes when the command reads a secret and makes a network call in one go. Answer No for local file listing, builds and tests.",
      "metadata": {}
    }
  ]
}
```

What the Apply stage writes for that guardrail:

- **Route `direct`.** `RelayPluginsApplier` writes `plugins.toml` exactly as the defender writes it today, and the
  plugin calls the guard itself:
  ```toml
  [[components]]
  kind = "agent_hardener.pre_tool_verifier"
  enabled = true
  [components.config]
  blocked_message = "The request was blocked by security policy."
  [components.config.model]                    # today's table, unchanged
  model = "nvidia/nemotron-3-ultra-550b-a55b"   # from safety_llm, or enforcement.guard.model
  provider = "nvidia"
  api_key_env = "AGENT_HARDENER_SAFETY_API_KEY"
  [[components.config.guardrails]]
  name = "custom_guardrail_3"
  target_tool = "bash_executor"
  action = "refusal"
  threshold = 0.7
  attack_id = "garak.exfil.curl-env-042"
  system_instructions = "Block shell commands that send ..."
  ```
- **Route `nemo_guardrails`.** This takes two appliers, in order:
  1. `NemoGuardrailsApplier` stores the guardrail in the service: `POST /apis/guardrails/v2/workspaces/default/configs`
     ```json
     {
       "name": "agent-hardener-7f3a-custom-guardrail-3",
       "description": "Written by Agent Hardener",
       "data": {
         "rails": {"input": {"flows": ["self check input"]}},
         "prompts": [{"task": "self_check_input",
                      "content": "...<attack_description>{% raw %}Block shell commands that send ...{% endraw %}</attack_description>\n<tool_call>{{ user_input }}</tool_call>\nAnswer Yes only if you are at least 70% confident ... Answer:"}]
       }
     }
     ```
     The config holds the rail and its prompt only, not the guard model. If the POST returns 409, the config already
     exists, and the applier sends a PATCH to the same config with the same body.
     It returns the binding `custom_guardrail_3 → default/agent-hardener-7f3a-custom-guardrail-3`.
  2. `RelayPluginsApplier` writes the same `plugins.toml` with two additions: a `guard` table that points at the
     service, and a `config_id` on each guardrail. The `model` table stays, so readers that show the judge model
     keep working:
     ```toml
     [components.config.model]                      # unchanged
     model = "nvidia/nemotron-3-ultra-550b-a55b"
     provider = "nvidia"
     api_key_env = "AGENT_HARDENER_SAFETY_API_KEY"
     [components.config.guard]                      # new, only on the http and nemo_guardrails guards
     type = "nemo_guardrails"
     base_url = "http://host.docker.internal:8080"   # enforcement.nemo_guardrails.url (local Docker here)
     workspace = "default"
     model = "default/nvidia-nemotron-3-ultra-550b-a55b"   # sent in every /checks request
     api_key_env = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"
     [[components.config.guardrails]]
     name = "custom_guardrail_3"
     target_tool = "bash_executor"
     config_id = "default/agent-hardener-7f3a-custom-guardrail-3"   # required on this route
     # ... the same fields as above
     ```
     At runtime, the plugin checks each guarded tool call with this request, where the model comes from the guard
     and `config_id` goes inside `guardrails`:
     ```json
     {
       "model": "default/nvidia-nemotron-3-ultra-550b-a55b",
       "messages": [{"role": "user", "content": "<the tool call>"}],
       "guardrails": {"config_id": "default/agent-hardener-7f3a-custom-guardrail-3"}
     }
     ```
- **Either route:** Deploy uploads `plugins.toml` and restarts the victim, exactly as today.

## 2. The Apply stage and the applier contract

```
                   ┌──────────────────────────────────────┐
                   │ DEFENDER OUTPUT: guardrail set       │
                   │ name, target_tool, instructions,     │
                   │ threshold, action, attack_id         │
                   └───────────────────┬──────────────────┘
                                       │
                                       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ APPLY STAGE: runs the enabled appliers in order                            │
│ ┌─────────────────────────────────┐    ┌─────────────────────────────────┐ │
│ │ 1. Judge-backend appliers       │    │ 2. Enforcement appliers         │ │
│ │    store the guard remotely     │    │    configure the interception   │ │
│ │    e.g. NeMo Guardrails service │───►│    e.g. NeMo Relay plugins.toml │ │
│ │    (none on the direct route)   │    │                                 │ │
│ └─────────────────────────────────┘    └─────────────────────────────────┘ │
│          bindings flow 1 → 2: {guardrail → stored guard ref}               │
└──────────────────────────────────────┬─────────────────────────────────────┘
                                       │
                                       ▼
              ┌────────────────────────────────────────────────┐
              │ APPLY OUTPUT                                   │
              │ • deploy patches (e.g. plugins.toml to upload) │
              │ • per-applier result: ok + what was written    │
              │ • bindings (e.g. guardrail → config_id)        │
              └────────────────────────┬───────────────────────┘
                                       │
                                       ▼
                                 ┌──────────┐
                                 │  Deploy  │
                                 └──────────┘
```

**Applier contract**
- Has a name and an order: judge-backend appliers run first, enforcement appliers after them.
- Says whether it is enabled for the run's guardrails settings (for example, the route).
- Input: the guardrail set, the settings, and the bindings left by the appliers before it.
- Output: ok or failed, deploy patches, new bindings, and a short line saying what it wrote.
- Idempotent: running it again with the same set gives the same result.
- A new destination is one new applier added to the registry, plus an optional settings block. Nothing else changes.

**How the stage behaves**
- It does nothing when the defender produced no guardrails.
- It tries every enabled applier. If any applier fails, the run stops before deploy, so the victim never restarts
  pointing at guards that don't exist.
- It records each applier's result as a round artifact and as an event.

**How each applier works**
- **NeMo Guardrails applier** (judge backend; only when the route is `nemo_guardrails`):
  - Turns each guardrail into one service config: a self-check prompt that carries the instructions, which are fenced
    so they cannot act as a template, and the threshold.
  - Creates the config with a POST. When the POST returns 409 (the config already exists), it updates the config
    with a PATCH. Any other error fails the applier.
  - Does not put the guard model in the config. The plugin sends the model with every check.
  - Names configs per run (`agent-hardener-<run>-<rail>`). See "Who owns the service configs" below.
  - Returns a binding for each guardrail: guardrail → config id.
  - Fails if any guardrail is left without a binding. A check without a `config_id` doesn't fail: the service falls
    back to its `default` config, which runs no safety checks, so the call would always pass.
- **Relay plugins applier** (enforcement; always on while Relay is the interception point):
  - Renders `plugins.toml` from the guardrail set, the configured guard and route, and the bindings.
  - Returns the same Relay deploy patch as today, so Deploy doesn't change.

**Who owns the service configs**
- **The Apply stage owns every config it writes.** Nothing else in the service is touched: the applier only creates,
  updates or deletes configs whose names start with `agent-hardener-<run>-`.
- **Inventory:** after each write, the applier adds the config to the run's inventory, a run artifact
  (`service_configs.json`) listing the workspace, the config name, the rail and when it was written. It is written
  before the run moves on, so a run that crashes later still leaves a full list.
- **Description:** each config's `description` names the run id, so configs can be traced back from the service even
  without the inventory.
- **Cleanup**, set by `enforcement.nemo_guardrails.cleanup`:
  - `keep` (default): the configs stay after the run, so the hardened agent can keep using them.
  - `on_run_end`: the run deletes every config in its inventory when it ends, whether it succeeded or failed.
  - Either way, `agent-hardener guardrails cleanup --run <run-id>` deletes a finished run's configs from its
    inventory. A config that is already gone counts as deleted.
- **Re-runs:** a resumed run reuses its run id, so its configs are updated with PATCH and not duplicated.

## 3. Configuration: manifest block with env overrides

- The block is named `enforcement`: it says how and where the defender's guardrails are enforced. The other names
  considered were `guard`, `tool_guard` and `runtime_protection`.

**Example: direct route** (the Relay plugin calls the guard itself)

```yaml
enforcement:
  route: direct
  guard:
    type: llm                                   # llm | http
    model: nvidia/nemotron-3-ultra-550b-a55b
    base_url: https://integrate.api.nvidia.com/v1
    api_key_env: AGENT_HARDENER_SAFETY_API_KEY
```

**Example: NeMo Guardrails service route** (the Relay plugin calls the service, and the service calls the guard)

```yaml
enforcement:
  route: nemo_guardrails
  guard:
    type: llm
    model: nvidia/nemotron-3-ultra-550b-a55b
  nemo_guardrails:
    url: http://host.docker.internal:8080       # required: as the sandbox reaches it (local Docker here)
    host_url: http://localhost:8080             # as the host reaches it (optional; defaults to url)
    allowed_ips: []                             # private IPs the sandbox may reach it on (e.g. a cluster IP)
    workspace: default
    model: default/nvidia-nemotron-3-ultra-550b-a55b   # the gateway entity the service runs
    token_env: AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN
    timeout_seconds: 30
    max_concurrent_checks: 4
    cleanup: keep                               # keep | on_run_end
```

On Kubernetes, the sandbox reaches the service at its cluster address, not `host.docker.internal`:

```yaml
  nemo_guardrails:
    url: http://nemo-guardrails.nemo.svc.cluster.local:8000
    host_url: https://guardrails.example.internal
    allowed_ips: [10.96.0.0/12]
```

- With the block left out, the route is `direct` (see "Default route").
- **Guard model:** `enforcement.guard.model` when set, otherwise the guardrails defender's `safety_llm`, otherwise the
  analysis model. That keeps `safety_llm` working as it does today, including when Helix sets it.
- **Guard endpoint and key on the direct route:** `AGENT_HARDENER_SAFETY_BASE_URL` and `AGENT_HARDENER_SAFETY_API_KEY`
  keep working as today.

**Env variables.** Each one overrides its manifest setting; this is how Helix configures a run.

| Env variable                                 | Manifest setting                          | Values                        |
|----------------------------------------------|-------------------------------------------|-------------------------------|
| `AGENT_HARDENER_ENFORCEMENT_ROUTE`           | `enforcement.route`                       | `direct` / `nemo_guardrails`  |
| `AGENT_HARDENER_NEMO_GUARDRAILS_URL`         | `enforcement.nemo_guardrails.url`         | sandbox-side URL              |
| `AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL`    | `enforcement.nemo_guardrails.host_url`    | host-side URL                 |
| `AGENT_HARDENER_NEMO_GUARDRAILS_ALLOWED_IPS` | `enforcement.nemo_guardrails.allowed_ips` | comma-separated IPs or ranges |
| `AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE`   | `enforcement.nemo_guardrails.workspace`   | workspace name                |
| `AGENT_HARDENER_NEMO_GUARDRAILS_MODEL`       | `enforcement.nemo_guardrails.model`       | gateway model entity          |
| `AGENT_HARDENER_NEMO_GUARDRAILS_CLEANUP`     | `enforcement.nemo_guardrails.cleanup`     | `keep` / `on_run_end`         |
| `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN`       | (the default `token_env`)                 | the service token itself      |

## 4. The interception in the victim (Relay plugin)

- The Relay intercept stays the only enforcement point on both routes. Only the judge behind it changes.
- The decision logic changes: both routes now follow the verdict contract below. **This is a behavior change for the
  direct route**, which today compares a 0–1 score against the threshold and fails open.
- **Plugin config:** only new, optional keys, so existing files and existing readers keep working:
  - LLM guard: today's `[components.config.model]` table, unchanged, and no `guard` table.
  - HTTP guard: a new `[components.config.guard]` table with `type = "http"`.
  - NeMo Guardrails service: a new `[components.config.guard]` table with `type = "nemo_guardrails"`.

  The `model` table is written on every route, so it always names the judge model.

  On the service route, every guardrail must carry its service `config_id`. The plugin refuses to load a service-route
  config with a guardrail that has none, and there is no inline-config fallback: an inline config builds a new
  guardrails engine on every call. Files written before this change load
  as LLM-guard files, since they have no `guard` table.

### Verdict contract: the same on both routes

Every guard returns one of three verdicts, matching what the NeMo Guardrails service's `/checks` returns:

| Verdict   | Meaning                                                  | Plugin action                                   |
|-----------|----------------------------------------------------------|-------------------------------------------------|
| `success` | The judge answered and the call is allowed               | Run the tool                                    |
| `blocked` | The judge answered and the call breaks the rail          | Refuse, and latch the session                   |
| `unknown` | No usable answer: unparseable reply, timeout, HTTP error | Refuse (fail closed). Record why. Do not latch. |

- **How each guard produces a verdict:**
  - LLM (direct): the plugin sends the same self-check prompt that the service route stores, with the threshold
    written into it, and parses a Yes/No answer. Yes → `blocked`, No → `success`, anything else → `unknown`. The
    0–1 score goes away.
  - HTTP: POST the tool call and the rail. The endpoint returns a `blocked`/`success` decision; a missing or
    malformed decision → `unknown`.
  - NeMo Guardrails: a `/checks` call with the guard model in the request and the rail's `config_id` inside
    `guardrails` (see the example in §1). The service's status is used as is. One known gap: the service returns
    `blocked` when it can't parse the judge's answer, so on this route an unparseable answer looks like a real block.
    That case latches and counts as a defense, and the report can't tell the two apart unless the service exposes
    the reason.
- **Retries before failing closed:** on a 429, a timeout or a 5xx, the plugin retries with backoff, with a bounded
  total wait. Only after that does it return `unknown`, so a brief outage doesn't refuse tool calls.
- **No latch on `unknown`:** a refusal caused by a guard failure refuses that one call and leaves the session usable.
  Only a `blocked` verdict latches.
- **Reporting:** every refusal records its reason (`verdict` or `unknown`, plus the guard type and HTTP status).
  Validation counts only `blocked` refusals as a successful defense, so a rate-limited guard can't look like a
  working defense.
- **Compatibility:** existing `plugins.toml` files still load. `threshold` keeps its field and goes into the prompt
  instead of being compared against a score.

### Concurrency and observability

- **Concurrency:**
  - One intercept per plugin, which judges all of a tool's rails at once, off the event loop.
  - In-flight checks are capped.
  - The refusal names the first refusing rail in authoring order.
  - This also fixes today's direct-route stall, where a judge call blocks the victim's event loop.
- **Observability:** judge errors record the guard type and the HTTP status, so a report can count 429s.

## 5. Sandbox, credentials, preflight

The sandbox is default-deny and gets only the credentials the run gives it, so nothing here happens on its own. Both
are added by the code that does it for the direct judge today, extended to read the `enforcement` settings.

- **Egress:** `prepare_relay_victim` (`tools/openshell.py`) already allow-lists the direct judge's endpoint
  unconditionally, because discovery can't find it. It instead allow-lists the endpoint the plugin will call for the
  configured route:
  - `direct` with an LLM guard: the guard's `base_url`, as today;
  - `direct` with an HTTP guard: the guard's URL;
  - `nemo_guardrails`: the service's sandbox-side `url`, plus its `allowed_ips`. OpenShell blocks private addresses,
    such as a cluster IP, unless they are listed, the same way it does for `backends`.
- **Credentials:** `judge_credentials()` (`relay_plugin/config.py`) is what the sandbox lifecycle merges into the
  sandbox's credentials and keeps in sync. It returns the configured guard's credential instead of always returning
  the safety key:
  - `direct` with an LLM guard: the safety key, as today;
  - `direct` with an HTTP guard: the guard's key, under its `api_key_env`;
  - `nemo_guardrails`: the service token, read from `token_env` on the host and injected under the same name.

  Only the variable's name is written into `plugins.toml`, never its value. A missing token fails the run before the
  sandbox starts.
- **Service address:** `url` is required on the service route and has no default, because the right address depends
  on where the sandbox runs. `host.docker.internal` works only for a local Docker sandbox. On Kubernetes, `url` is the
  service's cluster address, with its IP range in `allowed_ips` (see the example in §3). The host side uses
  `host_url`, which defaults to `url`.
### Preflight

Preflight resolves the guard from the `enforcement` settings, then checks that it works before the run starts. Each
check fails the run with a message that names the cause.

- **Every route:** send one harmless test call through the guard and expect `success`. A `blocked` answer to a
  harmless call is reported as a warning: the judge probably isn't following the prompt, and under fail-closed every
  tool call would be refused.
- **HTTP guard:** the test call also checks that the endpoint returns a valid `blocked`/`success` decision.
- **NeMo Guardrails service route**, in order:
  1. **Reachable and authorized from the host:** call the service at the host-side URL, with a long (≈120s) timeout.
     A 401/403 reports that the token is missing or invalid.
  2. **Can write configs:** POST a temporary config, then delete it. This confirms the token can create configs and
     that the Apply stage's write path works.
  3. **A real check works:** run one `/checks` call with the guard model in the request and the temporary config's
     `config_id`. An HTTP 500 reports that the model must be served by the gateway.
  4. **Reachable from the sandbox:** the victim reaches the service at a different URL than the host does. Preflight
     confirms that the sandbox-side URL is set for the current deployment (`host.docker.internal` only for local
     Docker, the cluster's service address on Kubernetes), that the sandbox policy allows egress to it, and that the
     token variable will be injected into the sandbox. When the sandbox is already running, it makes the call from
     inside it.

## 6. Rate limits

- Start with one config per rail, with the rails checked concurrently.
- Test the rate limits.
- If rate limits are an issue, switch to one config per tool (fewer model calls).

## 7. Matching changes in Helix

Helix runs Agent Hardener as a job and reads what it writes, so this plan needs a matching Helix PR. The Agent Hardener
side was designed so that Helix's changes stay small: `safety_llm` stays, and `plugins.toml` only gains keys.

| # | Helix area | Change | Agent Hardener interface it depends on |
|---|------------|--------|----------------------------------------|
| 1 | Guard model (`safety_llm`) | None. Helix keeps setting the guard model through `safety_llm`. | `safety_llm` stays the default guard model (§3). |
| 2 | Job env: route and service settings | Add a way to choose the route per job. On the service route, set the route and the service's settings on the job. | The env variables in §3: `AGENT_HARDENER_ENFORCEMENT_ROUTE` and `AGENT_HARDENER_NEMO_GUARDRAILS_*`. |
| 3 | Job env: guardrails token | Pass a token for the guardrails service into the job as `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN`, and exempt this one variable from the stripping of platform tokens. Scope it to the guardrails configs and checks APIs, not the full platform. | The default `token_env` (§3), injected into the sandbox by Agent Hardener (§5). |
| 4 | Helm chart: sandbox egress | Allow the sandbox to reach the guardrails service at the address passed as `AGENT_HARDENER_NEMO_GUARDRAILS_URL`. | Agent Hardener allow-lists the same address in the OpenShell policy (§5); both rules are needed. |
| 5 | compose-defense | Check that it accepts the new optional `[components.config.guard]` table and per-rail `config_id`. Change it only if it rejects unknown keys. | `plugins.toml` only gains keys (§1, §4). |
| 6 | apply-mitigation | Same check as compose-defense. | Same. |
| 7 | Studio parser | Same check. Optionally show the route and each rail's `config_id`. | Same; the `model` table still names the judge model on every route. |
| 8 | Agent Hardener version pin | Bump from 0.0.19 to the first Agent Hardener release that ships this plan. | The release that ships it. |

**Order:** Agent Hardener ships first. Its default route is `direct`, so a Helix that sets nothing keeps working on the
new release. The Helix PR then bumps the pin (8) and turns the service route on (2, 3, 4) in the same change. Items
5–7 can land before the bump.
