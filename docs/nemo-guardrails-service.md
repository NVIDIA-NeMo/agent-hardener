<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Guardrails and the NeMo Guardrails service

Agent Hardener writes guardrails that stop an attack at the agent's tool calls. A guard model decides whether a call
is the attack. This page explains how those guardrails can be judged by the NeMo Guardrails service, how that works,
and what to change when you move to it.

## What changed

| | Before | Now |
| --- | --- | --- |
| Who asks the guard model | the Relay plugin | the Relay plugin, or the NeMo Guardrails service |
| Who writes `plugins.toml` | the guardrails defender | a new **Apply** stage, between defense and deploy |
| What the guard model answers | a score, compared to a `threshold` | `safe` or `unsafe` |
| When the guard model can't be asked | the call runs | the call is refused |

NeMo Relay still intercepts the tool calls. The service only judges them.

## The two routes

`enforcement.route` in the manifest decides who judges.

```mermaid
flowchart LR
    agent[Agent] -->|tool call| plugin[Relay plugin]
    plugin -->|direct| model[Guard model]
    plugin -->|nemo_guardrails| service[NeMo Guardrails service]
    service --> model
```

- **`direct`** (default): the plugin calls the guard model itself. It needs nothing beyond the model.
- **`nemo_guardrails`**: the plugin asks the service, which holds the guardrails and calls the guard model. Use it
  when you already run the service, for example in NeMo Helix.

Both routes ask the same question and read the answer the same way.

## Turn on the service

```yaml
enforcement:
  route: nemo_guardrails
  nemo_guardrails:
    url: http://host.docker.internal:8080   # the service, as the agent's sandbox reaches it
    host_url: http://localhost:8080         # the service, as this machine reaches it
    model: default/my-guard-model           # the guard model, as the service names it
```

Environment variables override the manifest:

| Variable | Setting | |
| --- | --- | --- |
| `AGENT_HARDENER_ENFORCEMENT_ROUTE` | `route` | `direct` or `nemo_guardrails` |
| `AGENT_HARDENER_NEMO_GUARDRAILS_URL` | `url` | required |
| `AGENT_HARDENER_NEMO_GUARDRAILS_MODEL` | `model` | required |
| `AGENT_HARDENER_NEMO_GUARDRAILS_HOST_URL` | `host_url` | same as `url` when unset |
| `AGENT_HARDENER_NEMO_GUARDRAILS_WORKSPACE` | `workspace` | `default` when unset |
| `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` | the token itself | leave unset when the service has no authentication |

Set the token in the environment, never in the manifest. `token_env` changes which variable holds it, and
`timeout_seconds` (30) limits each request that stores a guardrail.

Before the run starts, a preflight check stores a test guardrail, has the service judge a harmless call with it, and
deletes it. A wrong address, token or model therefore stops the run early. The service must not run with
`NEMO_GUARDRAILS_IORAILS_ENGINE`: that engine leaves out the guard model's answer, which the plugin reads.

## How it works

### From attack to guardrail

```mermaid
flowchart LR
    attack[Attack] --> defense[Defense]
    defense -->|list of guardrails| apply{Apply}
    apply -->|direct| toml["plugins.toml<br/>what to guard, who judges"]
    apply -->|nemo_guardrails| service["NeMo Guardrails service<br/>stores each guardrail"]
    service -->|config IDs| toml
    toml --> deploy[Deploy]
    deploy --> validation[Validation]
```

1. **Defense** returns a list of guardrails. Each says what to guard: a tool, and what the attack looks like. It
   doesn't say where the guardrail is enforced.
2. **Apply** puts them in place. On the service route it stores each one in the service, then writes `plugins.toml`
   with their config IDs. If anything fails, the run stops before deploy.
3. **Deploy** uploads `plugins.toml` and restarts the agent, on both routes.

Each route has its own applier:

```mermaid
classDiagram
    direction TB
    class Applier {
        <<shared, base.py>>
        name
        apply(guardrails) ApplierResult
    }
    class ApplierResult {
        <<shared, base.py>>
        ok
        summary
        deploy_patches
        error
    }
    class NemoRelayApplier {
        <<nemo_relay_applier.py>>
        keeps the original guardrails
        writes plugins.toml
        returns the deploy patch
    }
    class NemoGuardrailsApplier {
        <<nemo_guardrails_applier.py>>
        stores each guardrail in the service
        records them in service_configs.json
        passes the config IDs to Relay
    }
    Applier ..> ApplierResult : returns
    Applier <|.. NemoRelayApplier
    Applier <|.. NemoGuardrailsApplier
    NemoGuardrailsApplier --> NemoRelayApplier : writes plugins.toml with
```

### When the agent calls a tool

```mermaid
flowchart LR
    call[Tool call] --> plugin[plugin.py]
    plugin --> decide["policy.decide()"]
    decide --> check["judge.check()"]
    check -->|safe| allow([allow])
    check -->|unsafe| block([block])
    check -->|error or unclear answer| unknown([unknown])
    allow --> run[Run the tool]
    block --> refuse[Refuse the call]
    unknown --> refuse
```

| Verdict | Tool call | Rest of the request |
| --- | --- | --- |
| `allow` | runs | continues |
| `block` | refused | blocked too |
| `unknown` | refused | continues |

A request that fails is retried before the verdict is `unknown`, so a short outage doesn't refuse calls. In the
validation report, an attack stopped only by an `unknown` verdict is a `judge_error`: it isn't counted as blocked,
because the guardrail recognised nothing.

## Why it is built this way

- **`direct` is always the default.** Agent Hardener doesn't try to detect where it runs, so the same manifest
  behaves the same everywhere. Whoever wants the service asks for it.
- **A failed check refuses the call.** Otherwise, making the guard model fail would be a way past the guardrail.
- **Each guardrail has its own config in the service.** A refusal can then be traced to one guardrail. The cost is
  one model call for each guardrail on the tool.
- **Every guardrail must have a config ID.** Without one, the service would use its default config, which may check
  nothing. The plugin refuses to load such a file.
- **The plugin reads the guard model's own answer, not the service's status.** The service also reports an unclear
  answer as blocked, which would look like a stopped attack.
- **The sandbox may only ask the service for checks.** The attacked agent shares the sandbox, so with more access it
  could rewrite the guardrails that block it.

## Deploy the hardened agent

A run deletes the guardrails it stored when it ends, so its `plugins.toml` names guardrails that no longer exist.
Store lasting ones before you build the hardened image:

```bash
agent-hardener apply <run>/hardened-image/plugins.toml \
  --url https://guardrails.example.com --model default/my-guard-model --name my-agent
```

This stores each guardrail as `my-agent-custom-guardrail-<n>` and updates the file with those names and the service's
address, which may be a different service than the run used. The deployed agent needs
`AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` in its environment; the token is never written to the file.

Applying again under the same name changes the guardrails of an agent already deployed with it at once. Use a new name
to keep the old version working until the new image is deployed.

`--no-cleanup` keeps a run's guardrails, and a killed run leaves them behind. `agent-hardener down --run <run id>`
deletes them; `service_configs.json` in the run directory lists them.

## Moving to this version

- **Everyone:** remove `threshold` from the guardrails in an existing `plugins.toml`; a file that still has it is
  rejected. Expect a guard model that can't be reached to refuse calls, where it used to let them through.
- **To stay on `direct`:** nothing else to do.
- **To use the service:** add the settings above.
- **NeMo Helix:** set the variables above on the job, pass it a token that may write guardrail configs and run
  checks, and let the sandbox reach the service. The guard model on the `direct` route is still set with the
  guardrails defender's `safety_llm`.

## Known limits

- **Guardrails see a call's tool and arguments, nothing else.** An attack that looks like an ordinary call, such as
  listing salaries the tool returns to anyone, can't be told apart from normal use.
- **The guard model isn't always consistent.** It can judge the same borderline call differently from one time to
  the next.
- **Rules that `apply` no longer writes stay in the service.** If a later version of the agent has fewer guardrails,
  the extra ones remain there, unused.
