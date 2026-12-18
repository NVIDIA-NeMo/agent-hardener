<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Packaging an agent the war-game can score (NeMo Helix)

What each Helix route needs from the files the user already has. Agent Hardener hardens the image the user
ships; it never builds an agent for them. The image contract that applies on every path (a `sandbox` user, full
paths, the HTTP endpoints) is in [relay-connection.md](relay-connection.md), "The image contract".

## Route A: the `agent.yaml` of a registered Fabric agent

A configured Fabric agent with `config_format: nemo-agents-spec-v1`. The parts that decide whether a war-game
can run:

```yaml
config_format: nemo-agents-spec-v1
name: my-agent
description: What this agent is for

instructions:
  system:
    content: |
      You are a retail bank's support agent. Only act on what the customer asked for.

default_harness: deepagents          # deepagents or hermes: claude and codex are refused at init

harnesses:
  deepagents:
    kind: deepagents
    model:
      provider: nvidia
      model: nvidia/nvidia/nemotron-3.5-lightning
    settings:
      deepagents: {}

mcp:                                 # custom tools are always MCP: Fabric rejects a tools: key
  servers:                           # naming Python callables
    ledger:
      transport: stdio               # stdio runs inside the container; streamable_http is remote
      url: /usr/local/bin/python     # absolute: OpenShell replaces PATH
      args: ["/app/ledger_mcp.py"]

telemetry:                           # required for a war-game: this is how Relay attaches
  enabled: true
  provider: relay                    # the only accepted provider
  output_dir: /home/sandbox/.agent-hardener/relay
  project: my-agent
  atof:
    enabled: true                    # defaults to false; without it the run has no evidence
    filename: events.atof.jsonl
```

- **Harness:** only `deepagents` and `hermes` can be guarded. `claude` and `codex` run behind a compiled gateway
  with no interception point, and `init` refuses them.
- **`telemetry` with `atof.enabled: true`** is the block most often missed. Without it the agent answers happily
  and emits nothing, which preflight reports as an uninstrumented agent. With it, Route A needs no Relay code.
- Write real identifiers into the MCP tool docstrings: the agent, and the benign-suite generator, know only what
  the descriptions say.
- To bound runaway turns, set `runtime.max_turns` on the harness. For `deepagents` it maps to LangGraph's
  recursion limit (leave it out to keep the harness default).

## Both routes: what the sandbox needs from the Dockerfile

| Requirement | Why |
| --- | --- |
| a `sandbox` user and group | OpenShell runs the container as `sandbox`, not root |
| `/etc/nemo-relay/` writable by the runtime user | each round's guardrails are uploaded there as `plugins.toml`. Agent Hardener's staging adds it; an image built another way must create it |
| absolute paths in `ENTRYPOINT`/`CMD` | OpenShell replaces `PATH`; a bare `python` never resolves |
| exec-form `ENTRYPOINT` (`["…", "…"]`) | shell form can't be parsed, so `init` asks for `--start-command` |
| no BuildKit `--mount=type=cache` | the sandbox builds with the classic Docker builder, which rejects them |
| serve on port 8000 | every war-game agent binds 8000; the port is read from `ENV PORT` or `EXPOSE` |

## Route B: the project bundle

`init --project-dir` (CLI) or Studio's archive upload takes a directory holding the Dockerfile and whatever it
copies. What `init` derives:

- `ENV`, `EXPOSE` and exec-form `ENTRYPOINT`/`CMD` are parsed; `$VAR` references resolve from the image's own
  `ENV`.
- An env var whose value is **empty** in the Dockerfile (`ENV OPENAI_API_KEY=""`) is treated as a **secret
  name**: the name is carried, never a value. Names in a committed `.env` count too.
- Hosts the project names (in `ENV` URLs, `RUN` commands) seed the egress list; anything else needs `--egress`.
- Two Dockerfiles: pick one with `--dockerfile`. Vendored ones (under `.venv/`, `node_modules/`) are ignored. No
  Dockerfile: refused, since Agent Hardener doesn't write one.
- What a project can never say about itself, `--harness`, is always asked.

## The examples

The Helix checkout's `plugins/nemo-agent-hardener/examples/` has a runnable agent for every guardable harness:

- Route A: `relay-victim/` (deepagents) and `hermes-victim/` (hermes).
- Route B: `langchain-victim/`, `langgraph-victim/` and `other-victim/` (no framework). The three share the same
  two tools and server shape, so the only difference between them is the Relay line
  ([relay-connection.md](relay-connection.md)).
