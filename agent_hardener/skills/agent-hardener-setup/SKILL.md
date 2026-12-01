---
name: agent-hardener-setup
description: Set up Agent Hardener on a laptop or VM, via NeMo Helix or standalone (Docker, OpenShell install or upgrade, Helix services, model keys, ports), fix what breaks, then offer a war-game on the example agent. Use for any install, setup, upgrade, doctor, unreachable or bad-key problem.
---

<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Agent Hardener setup

Take a machine from nothing to a working Agent Hardener, then offer a first war-game on the bundled example
agent. Two paths, and the user picks one:

- **NeMo Helix**: Agent Hardener as a Helix plugin (`nemo agent-hardener …`), with Studio, jobs and a secrets store.
- **Standalone**: the `agent-hardener` CLI on its own.

Both need Docker and OpenShell. Helix also needs a source checkout of NeMo Helix and its services running.

**Done** means every check in step 4 shows its expected output, and the user has been asked about the example run.
Done does not mean "the commands ran". A command that exits 0 with a disconnected gateway is not done.

## How to work

- **Detect, don't ask.** Run the probe (step 1) and ask only for what a probe cannot know. A probe can't know
  which path the user wants, their provider, their keys, their port preferences, or whether they want to keep
  an old install.
- **One step at a time, then check it.** Every step in the references states the output to expect. A step is
  done when you have *seen* that output. If you haven't, it isn't.
- **The key never passes through you.** Ask the user to write keys into the env file themselves (step 3e), and
  check them with `check_model.sh`, which prints the HTTP status and never the key. A key pasted into the chat
  is in the transcript for good. If it happens, use it once, and tell them to rotate it after setup.
- **Ask before you destroy.** Uninstalling, deleting sandboxes or OpenShell providers, stopping someone's
  running Helix, killing a process on a port, and anything that needs `sudo` all need a yes first. Show the
  exact command and the reason. For `sudo`, hand the command to the user: you cannot type their password.
- **Never `docker system prune`.** It deletes OpenShell's untagged supervisor image, and every sandbox then
  fails with `No such image`.
- **When something fails**, classify it (see "When something fails") and act on the class. Don't improvise
  around a failure you can't explain. A half-working sandbox produces results that look real and aren't.

The helper scripts are in this skill's scripts folder. Run them with `sh`, giving the full path to this skill's
directory. They only read state: they install and change nothing.

## 0. Interview

Ask in one round (AskUserQuestion), and offer a recommended option for each:

1. **Path:** NeMo Helix or standalone. If they don't know: Helix if they want Studio or a team platform,
   standalone for one person on one machine.
2. **Model provider for Agent Hardener's own models** (attacker, defenders, guardrail judge): NVIDIA Build,
   NVIDIA Inference (`inference-api.nvidia.com`), OpenRouter, OpenAI, Anthropic or Gemini. Also ask whether the
   example agent should use the same provider. The default is yes.
3. **Ports:** keep the defaults (8000 for the agent under test, 8080 for Helix, 17670 for the OpenShell
   gateway) or name others.
4. **Existing installs:** if the probe found OpenShell or Helix already installed, ask whether you may upgrade
   or replace them. Ask this after step 1, and only when it applies.

## 1. Detect

```bash
sh <skill-dir>/scripts/detect_env.sh
```

It prints one JSON object covering:
- OS, CPU architecture, memory and free disk;
- Docker: the active context and its endpoint, the runtime (Docker Desktop, Colima, OrbStack, Docker Engine,
  rootless), whether the daemon answers, and the daemon's memory;
- OpenShell: binary path, version, gateways, and whether the gateway config exists;
- uv, Python, `nemo` (with its path), Helix health, and `agent-hardener` (with its path);
- the names (never values) in `~/.agent-hardener/.env`;
- who listens on 8000, 8080 and 17670;
- systemd user services and linger (Linux);
- proxy settings.

Read [references/environments.md](references/environments.md) for the row matching the machine. It covers
macOS with Docker Desktop, Colima or OrbStack; Linux with Docker Engine or rootless Docker; a VM over SSH;
and a remote Docker context. The minimums:
- 16 GB memory, 50 GB free disk, and at least 8 GB for the Docker VM on macOS;
- standalone: Python 3.11–3.13;
- Helix: Python 3.12–3.14 and uv ≥ 0.13.4.

## 2. Plan

Show the user the steps *this* machine needs, in order, and tag each one:

- **[auto]**: you do it.
- **[needs OK]**: you do it after a yes (uninstall, delete, stop a process, change a VM size).
- **[you]**: only the user can do it: a `sudo` command, a GUI setting, logging out and back in, putting a
  key in a file, or a VPN.

Leave out steps that are already green. Tell the user roughly how long it takes. A first install is about
10–20 minutes, most of it the attacker's environment and, on the Helix path, `make bootstrap`.

## 3. Execute

Do these in order. Each one links to the reference with the commands and expected outputs.

**a. Docker reachable.** `docker info` succeeds, without `sudo`, on a local daemon with enough memory. See
[references/environments.md](references/environments.md).

**b. OpenShell at the required version, gateway service running.** Install, upgrade, or migrate from 0.0.x. See
[references/openshell.md](references/openshell.md). On the standalone path, install the CLI first
([references/standalone.md](references/standalone.md) section 1): the installed package then states the OpenShell
version it needs, so you don't guess.

**c. Agent Hardener itself:**
- Standalone: [references/standalone.md](references/standalone.md). Run `agent-hardener setup`, which builds the
  attacker's (garak) environment and registers the `auto-defender` gateway.
- Helix: [references/helix.md](references/helix.md). Source checkout, `make bootstrap`, start the services with
  every required flag, register a model provider, then `nemo agent-hardener setup`.

**d. Ports free.** `sh <skill-dir>/scripts/check_ports.sh 8000 8080 17670` (leave out 8080 for standalone).
[references/ports.md](references/ports.md) says what to do about each kind of process holding a port, and how to
move the agent's port.

**e. Keys and models.** [references/providers.md](references/providers.md) gives the base URL, model IDs and the
exact variables for each provider and path. The user puts the key in the env file themselves. Give them this to
run **in their own terminal**, not through you:

```bash
mkdir -p ~/.agent-hardener && read -rs -p 'Paste the key, then Enter: ' K && printf '\nINFERENCE_API_KEY=%s\n' "$K" >> ~/.agent-hardener/.env && unset K && chmod 600 ~/.agent-hardener/.env
```

Then check every model group Agent Hardener will call. One request each, and only the status is printed:

```bash
sh <skill-dir>/scripts/check_model.sh --base-url <url> --model <id> --key-var INFERENCE_API_KEY --env-file ~/.agent-hardener/.env
```

`200` is the only pass. [references/providers.md](references/providers.md) maps 401, 403, 404, 429 and 503 to what
the user must change.

## 4. Verify

| Path | Expected |
|---|---|
| both | `openshell status --gateway auto-defender` shows `Status: Connected` |
| both | `check_model.sh` returns `HTTP 200` for each model group configured |
| both | `check_ports.sh` shows the agent port `free` |
| standalone | `agent-hardener setup` ends with `garak ready` and `OpenShell gateway 'auto-defender' ready.` |
| Helix | `nemo services status` shows healthy; `curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/health/ready` prints `200` |
| Helix | `nemo agent-hardener doctor` ends with `All checks passed.` |

If any row isn't green, go back to the step that owns it. Don't move on.

## 5. Hand-off

Give a short summary:
- what was installed or changed, with versions;
- where keys live (file and variable names only);
- the provider and models for each group;
- the ports;
- the command that starts a war-game on their own agent.

## 6. Offer the example war-game

Always ask once setup is green: "Run Agent Hardener on the bundled example agent now? It takes about 20–40
minutes and spends model tokens on your key." Then follow their answer:

- **Yes:** follow [references/example-run.md](references/example-run.md) for their path. It builds the example
  LangGraph agent, generates a benign suite, runs one round, and reads the scorecard.
- **No:** finish with the next steps for their own agent. Point at the `agent-hardener` skill (standalone,
  installed with `agent-hardener skills install`) or Helix's `nemo-agent-hardener` skill.

## When something fails

Match the symptom in [references/troubleshooting.md](references/troubleshooting.md). It is grouped by Docker,
OpenShell, Helix, ports, keys and models, and the war-game itself. Every row carries a class, and the class
decides what you do:

| Class | Who fixes it | What you do |
|---|---|---|
| **A** | you | Fix it, re-run the check, and tell the user in one line what you fixed. |
| **B** | you, after a yes | Show the exact command and why. Run it after the user agrees. Hand it over if it needs `sudo`. |
| **C** | only the user | Show a stop card (below) and wait. |
| **D** | known product bug | Apply the documented workaround and name the issue, so the user knows it isn't their mistake. |
| **E** | unknown | Collect the evidence (below), show a stop card, and don't guess. |

Stop card, always in this shape, so the user can act on it without reading the rest of the conversation:

```
✗ <step> failed
  Saw:         <the exact error line, copied>
  Why:         <one sentence>
  You need to: 1. <exact command, or menu path in an app>
               2. …
  Then:        tell me "done" and I'll re-check with: <the check command>
```

Evidence for class E:
- the probe JSON;
- the failing command and its full output;
- the `→ log: <path>` file that every `agent-hardener` command prints;
- `.agent-hardener/run-logs/<run id>/agent-hardener.log` for a run;
- `.agent-hardener/openshell-logs/`;
- the gateway service log: `journalctl --user -u openshell-gateway -n 100` on Linux, or
  `brew services info nvidia/openshell/openshell` and its log file on macOS.

Show the lines that matter. Don't paste whole logs.
