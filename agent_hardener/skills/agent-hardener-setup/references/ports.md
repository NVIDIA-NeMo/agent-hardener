<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Ports

| Port | Who uses it | Must be |
|---|---|---|
| 8000 | the agent under test. Agent Hardener runs it in the sandbox and forwards it to `127.0.0.1:8000` on this machine, during `synth-benign` and `run` | **free** before each run. Don't start the agent yourself: Agent Hardener runs its own sandboxed copy |
| 8080 | NeMo Helix API and Studio (Helix path) | free before `nemo services run`, then held by Helix |
| 17670 | the OpenShell gateway | held by `openshell-gateway`. That's correct, and a free 17670 means the gateway is down |
| 4318, 6006 | optional observability (OpenTelemetry collector, Phoenix) | free only if the user turns observability on |

Check them all, with a free alternative named for each busy one:

```bash
bash <skill-dir>/scripts/check_ports.sh --suggest 8000 8080 17670
# 8000   busy  process=node pid=4410
#        suggest: 8002          ← the nearest free port above it
```

On Linux, a busy port whose owner shows as unknown belongs to another user. `sudo ss -ltnp 'sport = :8000'`
[you] shows who.

## When a port is busy

Act on who holds it. `check_ports.sh` labels the common cases:

| Holder | What it is | Do |
|---|---|---|
| `openshell … forward`, labelled "leftover" (no Agent Hardener command running) | a port forward from an earlier run that didn't clean up. On the Helix path a run is a job inside the services, so no command shows: first `nemo agent-hardener status --limit 5`; a run `running` or `created` means it is in progress (next row) | [auto], once the Helix check is clear, `openshell forward list`, then `openshell forward stop <port> <sandbox>`. Or, standalone, `agent-hardener down` in that run's directory [needs OK: it deletes that sandbox] |
| `openshell … forward`, labelled "war-game in progress" | another run that is still going: the forward is its child | never stop it. [you] wait for it, or run this one on another port (below). Two war-games at once also share the model key's rate limit and the Docker memory, so say so. Nothing else clashes: two different agents get their own sandboxes and project folders on the one `auto-defender` gateway. Two runs of the *same* agent from one folder do clash: wait for the first. For the example agent, the port is set in its manifest after the clone: example-run.md, "Port other than 8000". On one rate-limited key, ask about the limit (example-run.md) before starting a second run |
| `docker-proxy` / Docker Desktop / Colima | a container publishing the port | [needs OK] `docker ps --filter publish=8000`, then stop that container |
| NeMo Helix on 8080, healthy | Helix is already running | nothing to do: use it, with `NHX_BASE_URL` pointed at it |
| NeMo Helix on 8080, `/health/ready` not 200 | a hung or old Helix | [needs OK] stop and start it as helix.md, "Restart services that are already running" says |
| anything else, owned by this user | the user's own process | [needs OK] stop it, or move Agent Hardener to another port |
| anything else, owned by another user (`check_ports.sh` shows no owner; `ps -eo user,pid,args` names them) | someone else's process | never stop it, even if asked: it isn't this user's to stop. Move to another port. A moved Helix port goes in `--port`, the Studio URL and `NHX_BASE_URL`; tell the user to export `NHX_BASE_URL` in their profile so later terminals use it too |

Never kill a process the user didn't agree to stop. Moving the port is always an option.

## Moving the agent's port

Standalone, at init (stored in the manifest as `agent.port`):

```bash
agent-hardener init … --port 8001
```

Then add `PORT: "8001"` under `agent.env` in the manifest `init` wrote, if the agent reads its port from `PORT`
(standalone `init` has no `--env` flag).

For a manifest that already exists, edit `agent.port` in `agent-hardener.yaml`. If the agent reads its port
from `PORT` (the bundled example does), also set it in `agent.env`:

```yaml
agent:
  port: 8001
  env:
    PORT: "8001"
```

Helix: `nemo agent-hardener run --manifest-id <name> --port 8001`. Helix's own port is `--port` on
`nemo services run`. If it changes, `NHX_BASE_URL` and `NHX_STUDIO_PLATFORM_BASE_URL` must change to match.

Port 17670 can't move: Agent Hardener's setup registers the gateway at `https://127.0.0.1:17670` (and sandboxes
call back to that port), so there is no free port to suggest. If something else holds 17670, it has to move or
stop: the user's own program [needs OK], or another user's (never stop it: take turns, or another machine).

## Offering free ports

When 8000 or 8080 is held by something the user wants to keep, don't just report it: offer the `suggest:` port
from `check_ports.sh --suggest` (re-check it right before use, since ports change), and say where it goes:
- **the agent under test** (default 8000): `agent.port` and `PORT` under `agent.env` in the manifest, or
  standalone `init --port` (below);
- **Agent Hardener on Helix** (Helix's port, default 8080): `nemo services run --port`, the Studio URL and
  `NHX_BASE_URL` (helix.md);
- **the OpenShell gateway** (17670): fixed, see above.
Standalone Agent Hardener itself listens on no port; only the agent under test and the gateway do.
