<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Machines and Docker runtimes

Agent Hardener runs the agent under test as a container, inside an OpenShell sandbox, on **this machine's
Docker**. So Docker has to answer before anything else, and it has to be a daemon OpenShell's gateway can reach
over a local socket.

## Minimums

| Item | Need | Why |
|---|---|---|
| Memory | 16 GB (32 GB recommended) | the sandboxed agent alone takes about 8 GB, plus the attacker, plus Helix on that path |
| Docker memory (macOS VM) | at least 8 GB | an undersized VM OOM-kills the agent mid-attack, and attacks then look "unblocked" when the agent simply died |
| Free disk | 50 GB | the attacker's environment is about 2–6 GB, Helix about 2 GB, and every run adds images and logs |
| CPU | x86_64 or arm64 | both work; images build natively |
| Python | standalone 3.11–3.13; Helix 3.12–3.14 | the package's own supported range |

Check:

```bash
docker info --format '{{.ServerVersion}} {{.MemTotal}}'   # prints a version and a byte count
df -h ~                                                     # Avail >= 50G
```

## Pick the row for this machine

The probe's `docker.runtime` field names the row.

### Linux, Docker Engine (`engine`)

- `docker info` says `permission denied … docker.sock`: the user isn't in the `docker` group. **[you]**:
  `sudo usermod -aG docker $USER`, then log out and back in. A new SSH session counts; `newgrp docker` works
  for one shell only. Agent Hardener calls Docker without `sudo`, so running it with `sudo` is not a fix.
- `Cannot connect to the Docker daemon`: the daemon is stopped. **[you]**:
  `sudo systemctl enable --now docker`.
- Docker not installed: **[you]** install Docker Engine from https://docs.docker.com/engine/install/ for the
  distribution. Don't use the distribution's old `docker.io` package if a newer one is available, because Agent
  Hardener needs `docker compose` (the plugin) for agents with backends.

### Linux, rootless Docker (`rootless`)

Works, with one difference: the socket is `unix:///run/user/<uid>/docker.sock`. `agent-hardener setup`
follows the active `docker context`, so make sure the rootless context is the active one
(`docker context use rootless`) *before* running setup. Running setup first writes the wrong socket into the
gateway config. In that case, switch the context and run setup again.

### Linux VM over SSH (probe: `ssh_session: true`)

- The OpenShell gateway is a systemd *user* service, so it stops when the last session logs out unless
  lingering is on. **[you]**: `sudo loginctl enable-linger $USER`. Check: `loginctl show-user $USER -p Linger`
  shows `Linger=yes`.
- On the Helix path, Studio runs on the VM's port 8080. To open it from a laptop:
  `ssh -L 8080:localhost:8080 <vm>`, then browse to `http://localhost:8080/studio/`.
- No `systemctl --user` at all (some containers, WSL without systemd): the gateway can't run as a service.
  OpenShell's installer needs systemd on Linux. Say so plainly (class C) and suggest a VM with systemd.

### macOS, Docker Desktop (`docker-desktop`)

- Start Docker Desktop, then wait until `docker info` answers.
- Memory: **[you]** Docker Desktop → Settings → Resources → Memory, at least 8 GB, then Apply & Restart.
- The sandbox supervisor runs inside Docker Desktop's VM, where `127.0.0.1` is the VM, not the Mac. The gateway
  config therefore needs `grpc_endpoint = "https://host.docker.internal:17670"`. `agent-hardener setup` and
  `nemo agent-hardener setup` write it. Without it, every sandbox fails with `ControlSupervisorStartFailed`.
- Use the Docker driver, not OpenShell's VM driver. The VM driver needs an ext4 tool from Homebrew whose
  output the OpenShell kernel can't mount.

### macOS, Colima (`colima`)

- Colima's default VM has **2 GB of memory**, which is too small. Check: `colima list` (the MEMORY column).
  **[needs OK]** (it restarts the VM, which stops running containers):
  ```bash
  colima stop && colima start --memory 8 --cpu 4 --disk 60
  ```
- Colima registers its own `docker context` (`colima`, or `colima-<profile>`). It must be the active one:
  `docker context use colima`. A Docker Desktop socket left behind next to Colima, or the reverse, makes Docker
  talk to a stopped runtime.
- Sandboxes reach the host as `host.lima.internal` on some Colima releases. `setup` asks Colima which alias it
  resolves and writes that one. If Colima's network was changed after setup, run setup again.
- The host-gateway IP inside Colima is `192.168.5.2`, not Docker's usual `172.17.0.1`. Agent Hardener
  resolves it at run time, so nothing needs configuring. This is only a note for reading policies.

### macOS, OrbStack (`orbstack`)

Behaves like Docker Desktop: it serves `host.docker.internal`, and `setup` handles the gateway config.
Memory is set in OrbStack → Settings → System. Make sure `docker context use orbstack` is active.

### Remote Docker (`remote`: an `ssh://` or `tcp://` context)

Agent Hardener's docker commands (builds, compose) follow the active context, wherever it points. **The
OpenShell gateway does not.** Its Docker driver needs a local socket path, and it reaches each sandbox's
supervisor over the local network and port-forwards the agent to `127.0.0.1`. A daemon on another host breaks
all three. So:

- **Supported:** run the whole setup *on* the Docker host. SSH into it and follow this skill there. It is then
  the "Linux VM over SSH" row.
- **Supported:** keep a remote context for other work, but switch to a local one for Agent Hardener:
  `docker context use default` (or `colima` / `desktop-linux` / `orbstack`) before `setup`.
- **Not supported:** OpenShell on this machine running sandboxes on a remote daemon. If `setup` already ran
  with a remote context active, the gateway config holds a non-socket `socket_path`. The probe shows it as
  `openshell.gateway_socket_path` starting with `ssh://` or `tcp://`. Switch to a local context and run setup
  again, which rewrites it.
- **No Docker at all here** (standalone only): `agent-hardener stage` writes the agent's build context, so it
  can be built and pushed elsewhere. `run --victim-image <ref>` then skips the local build. OpenShell's gateway
  still needs a compute driver, so this applies only when the gateway itself runs somewhere with one.

### Windows

OpenShell's installer publishes Linux and Apple Silicon macOS builds only. On Windows:
- use WSL2 with a systemd-enabled distribution (Ubuntu), and follow the Linux rows inside WSL;
- Docker Desktop's WSL integration counts as `docker-desktop`, and Docker Engine installed inside WSL counts as
  `engine`.

This path hasn't been tested end to end, so tell the user, and report what happens.

## Proxies and mirrors

When `network.https_proxy` is set, or the user is on a corporate network:
- check `curl -sI https://pypi.org/simple/ | head -1` (expect `HTTP/2 200`) and the provider's base URL;
- a private PyPI mirror that lacks a package fails builds with a confusing resolver message, for example
  "cannot install langgraph" when the mirror only lacks `pydantic-core`. Ask for
  `pip download --no-deps <the package>` against the mirror before touching dependencies.

A sandboxed agent's traffic leaves through OpenShell's own egress proxy, to the allow-listed hosts only. If the
agent's model is reachable only through a corporate proxy, expect its calls to fail, and say so (class C). This
setup hasn't been tested on a proxied network, so report what happens.
