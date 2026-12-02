<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Troubleshooting

Start from the command's complete log: every command ends with `→ log: <path>`
(`.agent-hardener/logs/<command>-<UTC time>.log`, or `AGENT_HARDENER_LOG_FILE` when set), and that file holds
every record, tracebacks included. Or rerun with `--debug` to see the same records on the console as they
happen. A run's build and infra output is also in `.agent-hardener/run-logs/<run id>/agent-hardener.log`, and
OpenShell's own output is under `.agent-hardener/openshell-logs/`. If the caller set `AGENT_HARDENER_ERROR_FILE`,
a failed command also writes its classified error there.

| Symptom | Cause | Fix |
| --- | --- | --- |
| `openshell status` not `Connected` | Gateway service not installed or not running | Install OpenShell with the native installer (below), then `agent-hardener setup`. |
| Every sandbox fails with `ControlSupervisorStartFailed` (macOS) | Gateway config lacks `grpc_endpoint` under Docker Desktop | `agent-hardener setup` writes `~/.config/openshell/gateway.toml`; restart the gateway service. |
| `INFERENCE_API_KEY is not set` | No key in the env file or shell | Add it to `.env`, pass `--env-file .env`. |
| Model check fails before the build | Wrong `AGENT_HARDENER_MODEL`, URL, or key | Pick a model from the list the error prints. |
| `<KEY> is set in the environment and differs from .env` | An exported value shadows the env file | `unset <KEY>` to use the file, or change the export. |
| Attack model unchanged after setting `GARAK_*` | `garak-scan.yaml` exists and wins | Edit the model fields in `garak-scan.yaml`. |
| "victim not instrumented" | Relay never started in the agent | Start it with `nemo_relay.plugin.activate(PluginConfig())` at startup, held open — see relay-connection.md. |
| Run fails saying Relay saw no tool calls | Tool calls bypass Relay | Route tools through Relay (middleware, or `create_tool_node` for a hand-built LangGraph graph). |
| No guardrails written, or the agent keeps going after a refusal (hand-built LangGraph) | Model calls bypass Relay | Send the model node through `nemo_relay.llm.execute` — see relay-connection.md. |
| Agent never starts in the sandbox | `start_command` relies on `PATH`, or the image lacks the `sandbox` user | Use full paths; follow the image contract. |
| `mkdir: cannot create directory '/etc/nemo-relay'` | The image was built outside `agent-hardener stage`, which creates it | Build from `agent-hardener stage` output, or `mkdir -p /etc/nemo-relay` and `chown` it to `sandbox` in the Dockerfile. |
| Tool calls fail with connection errors | Host not allowed by the sandbox | Add it to `egress`, or a `backends` entry for local services. |
| `--dockerfile requires at least one --binary` | `init` needs both | Pass `--binary '<glob>'`. |
| New API key ignored | The sandbox kept the old provider | Run without `--reuse` so the sandbox is rebuilt. |
| Warning about image digest drift | `--victim-image` built from another manifest or version | Re-run `agent-hardener stage`, rebuild, push. |
| No garak / attacker fails to start | `setup` never ran | `agent-hardener setup` (`--force` to rebuild garak's venv). |

## Error categories

A failed command names a category. To check a host before a run, run `agent-hardener preflight`: it checks
OpenShell and its gateway, Docker when the gateway needs it, and garak. With `--config agent-hardener.yaml`
it runs the full pre-run check, including a one-token test call to each model. It reports every failed check
in one error, so fix them all before retrying.

| Category | Cause | Fix |
| --- | --- | --- |
| `config` | A file the run names is missing: the env file, `secrets_file`, a backend compose file, or the garak interpreter. | Fix the path in the manifest or on the command line. |
| `setup` | `agent-hardener setup` could not build the garak venv, often network or proxy access to PyPI. | Fix the cause in the error, then `agent-hardener setup --force`. |
| `model_unavailable` | Wrong model id, URL or key, or no `INFERENCE_API_KEY`. A busy provider (429 after the retry budget) also fails the check. Also raised when the attacker's own model is unusable. | Pick a model from the list the error prints, fix the key, or retry later. |
| `sandbox` | Docker is down, the gateway is not connected or too old, or the victim's host port is taken. | Start Docker, `openshell status`, free the port or set another `agent.port`. |
| `victim_unavailable` | The victim could not be built, did not become healthy, or stopped answering. In validation: HTTP 5xx on 5 prompts in a row over at least 30 seconds. From the attack stage: the victim did not answer garak, or one turn took longer than `garak.request_timeout`. | Read the victim's log. A malformed guardrail or policy often stops it loading. Raise `garak.request_timeout` if turns are legitimately long. |
| `victim_not_instrumented` | Relay is not attached, never started, or tool calls bypass it. | See relay-connection.md. |
| `atof_sync_failed` | The victim's `events.atof.jsonl` could not be copied out of the sandbox. | `openshell sandbox list` to check it is running; check the victim writes the file to its artifacts directory. |
| `attack_no_tool_traffic` | Relay traced the attacks but the model never asked for a tool, so there is nothing to guard. | Raise `attack_intensity` or `garak.max_attempts_per_tool`; check the attacker sees the victim's tools. |
| `attacker_failed` | garak timed out on a heavy agent, or crashed. | Raise `garak.timeout_s`, lower `attack_intensity`, then rerun. |
| `benign_suite_failed` | No usable benign suite. | `agent-hardener synth-benign`, then `--benign-suite PATH`. |
| `defenders_failed` | No defender produced a mitigation. | Check the analysis model and key and the per-defender errors in the round log. |
| `attacks_out_of_scope` | Every defender abstained: the attacks are outside what the configured defenders can mitigate. | Add a defender that covers them, or aim the attacks at the protected surface. |
| `guardrail_judge_failed` | The guardrails' safety judge failed on most guarded calls (over half, at least 3), so they were allowed unscored. | Check `AGENT_HARDENER_SAFETY_API_KEY` and `AGENT_HARDENER_SAFETY_BASE_URL` (or the inference key and endpoint they fall back to), and that the sandbox can reach that endpoint. |
| `unexpected` | An error that is not classified. | Read the command's log for the traceback. |

## Where a run can stop

In order. If a later round stops the run, the report for the rounds already finished is still written.

| Stage | Categories it can raise | Fix |
| --- | --- | --- |
| Preflight (host tools, then models) | `sandbox`, `config`, `model_unavailable` | `agent-hardener preflight --config <manifest>` lists each with its fix. |
| Benign suite load | `benign_suite_failed` | `agent-hardener synth-benign`, then `--benign-suite`. |
| Backends and victim sandbox start (build, health, Relay probe) | `sandbox`, `victim_unavailable`, `victim_not_instrumented` | Rows above. |
| Attack | `attacker_failed`, `model_unavailable`, `victim_unavailable`, `atof_sync_failed`, `victim_not_instrumented`, `attack_no_tool_traffic` (the tool-path check runs after the first round's attacks) | Rows above. |
| Defense | `defenders_failed`, `attacks_out_of_scope` | Fix the defenders' model, or add a defender. |
| Deploy | None: a failed deploy does not stop the run; it marks the round failed in the report. | Read the deploy output in the round log. |
| Validation | `victim_unavailable`, `guardrail_judge_failed` | Rows above. |

## Installing OpenShell

```bash
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | OPENSHELL_VERSION=v0.1.6 sh
openshell status
```

Upgrading from 0.0.x: delete every 0.0.x sandbox, uninstall the old CLI and service, remove the old state
directory (`~/.local/state/openshell`), then install as above and run `agent-hardener setup`. A 0.0.x gateway
database crashes the 0.1 gateway at startup.
