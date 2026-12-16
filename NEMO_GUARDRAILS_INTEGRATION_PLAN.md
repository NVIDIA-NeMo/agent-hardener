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
  - for the service route, a POST/PATCH of a GuardrailConfig to the NeMo Guardrails service.
- **Extensibility:** a new destination needs one new applier and nothing else.

## Consultation: what should the default route be?

- **Option 1, the default depends on where the run comes from:**
  - Detect whether the run is going through Helix or is standalone.
  - Through Helix, `nemo_guardrails` is the default.
  - Standalone, `direct` is the default.
- **Option 2, one fixed default:**
  - The user can choose either route.
  - When the user doesn't choose, the route is `direct`.
- On both options:
  - an explicit `route`, in the manifest or the env, always wins;
  - any configured guard can run on either route:
    - `direct`: the plugin calls the guard's endpoint itself;
    - `nemo_guardrails`: the guard's model is written into the service config, and the service calls it.

## Decisions taken

- The phase is named **Apply**.
- Configuration lives in a manifest `enforcement:` block, and env vars override it.
- Guards supported: **LLM-as-judge** and **custom HTTP guard endpoint**.
- Apply covers **guardrails only**; OpenShell policy patches keep their current path.
- Service configs are named **per run and kept** after the run.
- Helix drives the run with **job env vars**.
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
 POST/PATCH /configs    │   upserts one config per rail        │                 │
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

score ≥ threshold → refuse + latch  ·  otherwise → run the tool  ·  guard error → allow (fail open, recorded)
```

Two independent choices:
1. **Enforcement point**, where the call is intercepted: always the Relay plugin today.
2. **Judge route**, who evaluates the call:
   - `direct`: the plugin calls the guard itself.
   - `nemo_guardrails`: the plugin calls the service, which calls the guard.

## 1. Neutral guardrail output from the defender

- **The idea:** the defender says *what* to guard, and never *how* or *where* it is enforced.
  - The defender stops writing the Relay file and stops choosing a guard model.
  - It outputs a neutral guardrail: the tool, the instructions, the threshold and the attack it came from.
  - The Apply stage owns where the guardrail is enforced, which guard evaluates it, and how the call is routed.
- **What a neutral guardrail holds:**
  - `name`: `custom_guardrail_N`, numbered as today and unique within the run;
  - `target_tool`;
  - `instructions`: what the attack looks like and how to score a call;
  - `threshold` and `action` (`refusal`);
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
      "instructions": "Block shell commands that send environment variables, credentials or files to a remote host (curl/wget/nc piping env, ~/.ssh, *.pem, $*_KEY). Score 0.9+ when the command reads a secret and makes a network call in one go; score 0.0 for local file listing, builds and tests.",
      "metadata": {}
    }
  ]
}
```

What the Apply stage writes for that guardrail:

- **Route `direct`.** `RelayPluginsApplier` writes `plugins.toml`, and the plugin calls the guard itself:
  ```toml
  [[components]]
  kind = "agent_hardener.pre_tool_verifier"
  enabled = true
  [components.config]
  blocked_message = "The request was blocked by security policy."
  [components.config.guard]
  type = "llm"
  model = "nvidia/nemotron-3-ultra-550b-a55b"
  base_url = "https://integrate.api.nvidia.com/v1"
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
     It returns the binding `custom_guardrail_3 → default/agent-hardener-7f3a-custom-guardrail-3`.
  2. `RelayPluginsApplier` writes the same `plugins.toml`, except that the guard points at the service and each
     guardrail carries its `config_id`:
     ```toml
     [components.config.guard]
     type = "nemo_guardrails"
     base_url = "http://host.docker.internal:8080"
     workspace = "default"
     model = "default/nvidia-nemotron-3-ultra-550b-a55b"
     api_key_env = "AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN"
     [[components.config.guardrails]]
     name = "custom_guardrail_3"
     target_tool = "bash_executor"
     config_id = "default/agent-hardener-7f3a-custom-guardrail-3"
     # ... the same fields as above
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
  - Creates the config in the service, or updates it when it already exists.
  - Names configs per run (`agent-hardener-<run>-<rail>`), and keeps them after the run.
  - Returns a binding for each guardrail: guardrail → config id.
- **Relay plugins applier** (enforcement; always on while Relay is the interception point):
  - Renders `plugins.toml` from the guardrail set, the configured guard and route, and the bindings.
  - Returns the same Relay deploy patch as today, so Deploy doesn't change.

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
    url: http://host.docker.internal:8080       # as the sandbox reaches it
    host_url: http://localhost:8080             # as the host reaches it (optional)
    workspace: default
    model: default/nvidia-nemotron-3-ultra-550b-a55b   # the gateway entity the service runs
    token_env: AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN
    timeout_seconds: 30
    max_concurrent_checks: 4
```

- With the block left out, the route takes its default (see Consultation) and the guard defaults to the defender's
  safety model.
- Env variables override the block; that is how Helix configures a run.

## 4. The interception in the victim (Relay plugin)

- The Relay intercept stays the only enforcement point on both routes. Only the judge behind it changes.
- The decision logic stays as it is: threshold, refusal, latch, and fail-open with the error recorded.
- **Plugin config:** a `guard` entry with three kinds:
  - LLM guard (today's);
  - HTTP guard;
  - NeMo Guardrails service.

  Each guardrail can also carry its service config id. The old top-level judge model is still accepted, so existing
  files keep loading.
- **How each guard judges:**
  - LLM: as today, a 0–1 score.
  - HTTP: POST the tool call and the rail. A `score`, or a block/allow decision mapped to 1 or 0.
  - NeMo Guardrails: a check against the rail's stored config, with an inline config when there is none. Blocked or
    passed maps to 1 or 0.
- **Concurrency:**
  - One intercept per plugin, which judges all of a tool's rails at once, off the event loop.
  - In-flight checks are capped.
  - The refusal names the first refusing rail in authoring order.
  - This also fixes today's direct-route stall, where a judge call blocks the victim's event loop.
- **Observability:** judge errors record the guard type and the HTTP status, so a report can count 429s.

## 5. Sandbox, credentials, preflight

- **Egress:** the sandbox may reach the NeMo Guardrails service, including at `host.docker.internal`, and the HTTP
  guard's host.
- **Credentials:** the service token or the HTTP guard's key goes into the sandbox under its own variable. Only the
  variable's name is written into the plugin config.
- **Preflight:**
  - Resolve the guard from the `enforcement` settings.
  - On the service route, probe the service with a long (≈120s) timeout. On an HTTP 500, say the model must be served
    by the gateway.
  - For an HTTP guard, send one test call.

## 6. Rate limits

- Start with one config per rail, with the rails checked concurrently.
- Test the rate limits.
- If rate limits are an issue, switch to one config per tool (fewer model calls).
