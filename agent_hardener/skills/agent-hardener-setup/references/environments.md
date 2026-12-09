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
| Docker memory (macOS VM) | at least 8 GB (the VM reports a little less than it was given: 7.5 GB or more in `docker info` counts as 8) | an undersized VM OOM-kills the agent mid-attack, and attacks then look "unblocked" when the agent simply died |
| Free disk | 50 GB | the attacker's environment is about 2–6 GB, Helix about 2 GB, and every run adds images and logs. Below 50 GB, warn and go on. Below 10 GB, stop: the image build fails |
| CPU | Linux: x86_64 or arm64. macOS: Apple Silicon only | OpenShell publishes no Intel macOS build (probe `blockers`: `intel-macos`); see "Intel Mac" below |
| Python | standalone 3.11–3.13; Helix 3.12–3.14 | the package's own supported range. uv installs one, so the system Python doesn't matter |
| glibc (Linux) | 2.28 or newer | OpenShell's packages need it: CentOS/RHEL 7 and Ubuntu 18.04 are too old (probe `host.glibc`) |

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
  for one shell only, and not for the shell you run commands in. Logging out ends this agent session too, so
  the stop card says to start the agent again afterwards. Agent Hardener calls Docker without `sudo`, so running it
  with `sudo` is not a fix.
- `Cannot connect to the Docker daemon`: the daemon is stopped. `sudo systemctl enable --now docker`:
  **[needs OK]** with passwordless sudo (`sudo -n true` succeeds), otherwise **[you]**. First check the
  probe's `docker.all_contexts`. When the active context points at a stopped daemon but another context works
  (rootless, Colima), switching context is the fix, not starting a daemon. `docker context use <name>` changes the
  user's default for every shell, so it is [needs OK].
- Docker not installed: **[you]** the hand-over in "Installing Docker Engine on Linux" below. Don't use the
  distribution's old `docker.io` package, because Agent Hardener needs `docker compose` (the plugin) for agents
  with backends.

### Installing Docker Engine on Linux

One [you] block (it needs `sudo`), from Docker's own install pages (https://docs.docker.com/engine/install/).
Pick by the probe's `host.os_version` (the `ID` from `/etc/os-release`). Ubuntu:

```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Debian: the same block with these two lines instead of the `curl … gpg` and `echo "deb …"` lines:

```bash
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
```

Fedora 41 and later (`dnf` is dnf5; on older Fedora: `sudo dnf -y install dnf-plugins-core && sudo dnf
config-manager --add-repo <the same URL>`; on RHEL, Rocky or Alma 8/9, dnf4: `sudo dnf -y install dnf-plugins-core && sudo dnf config-manager --add-repo
https://download.docker.com/linux/rhel/docker-ce.repo` instead of the `addrepo` line):

```bash
sudo dnf remove -y podman-docker            # only on a podman machine: it owns /usr/bin/docker
sudo dnf config-manager addrepo --from-repofile=https://download.docker.com/linux/fedora/docker-ce.repo
sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Leave out the `usermod` line when the probe showed `user_in_docker_group: true` *and* that group came from a real
Docker Engine (not on a snap or podman machine, where it may be left over or created by the shim). The group
takes effect after logging out and back in, which ends this agent session: the card says to start the agent again.
The OpenShell installer can sit at the end of the same block, since it needs a running Docker Engine. Until the
user has logged in again, its gateway may report not connected (the new group isn't active yet). That's
expected: check `openshell status` after the re-login, not before.

Check: `hash -r; command -v docker` prints `/usr/bin/docker`, `docker --version` says Docker (not podman),
`docker compose version` answers, and `docker info` works without `sudo`.

### Linux, rootless Docker (`rootless`)

Works, with one difference: the socket is `unix:///run/user/<uid>/docker.sock`. The probe shows it as
`docker.rootless_socket_exists: true`, and a `rootless` entry in `docker.all_contexts`, even while the active
context is still the default (rootful) one, which then reports as `engine` and unreachable. `agent-hardener setup`
follows the active `docker context`, so make sure the rootless context is the active one
(`docker context use rootless`, [needs OK]) *before* running setup. Running setup first writes the wrong socket into the
gateway config. In that case, switch the context and run setup again.

When both daemons answer, ask which one the user's agents use, and use that (no preference: the rootful default,
which is the more common setup). Rootless Docker is itself a user service: `systemctl --user is-enabled docker`
must print `enabled`, and lingering matters for it as for the gateway. Image builds follow the active context while
the gateway keeps the socket setup wrote, so a later context switch needs setup again.

### Linux, Docker Desktop for Linux (probe `os: Linux`, runtime `docker-desktop`, context `desktop-linux`)

Docker Desktop on Linux runs the daemon in its own VM, like on macOS, but `setup` writes `grpc_endpoint` only on
macOS, so sandboxes may not reach the gateway at `127.0.0.1:17670`. Unverified: say so. Recommend Docker Engine
next to it ("Installing Docker Engine on Linux", a [you] block), then make the `default` context active
([needs OK]) before setup: installing Engine doesn't switch it. Desktop can stay for other work, reached with
`docker --context desktop-linux …` or by switching back (then re-run setup before the next war-game). If the user keeps Desktop only, go on with the caveat:
the first sandbox (`synth-benign`) is the test, and `ControlSupervisorStartFailed` there means switch.

### Linux VM over SSH (probe: `ssh_session: true`)

- (`sudo loginctl enable-linger $USER` is [needs OK] when `tools.sudo` is `root` or `passwordless`, else [you].)
- The OpenShell gateway is a systemd *user* service, so it stops when the user's last session logs out unless
  lingering is on. Plan it on every SSH machine, and on a desktop when runs should continue after the user logs
  out. On a desktop the user stays logged into, it can wait. `sudo loginctl enable-linger $USER` (tagged as in the line above). Check: `loginctl show-user $USER -p Linger`
  shows `Linger=yes`.
- On the Helix path, Studio runs on the VM's port 8080. To open it from a laptop:
  `ssh -L 8080:localhost:8080 <vm>`, then browse to `http://localhost:8080/studio/`.
- `systemctl --user` fails with `Failed to connect to bus`, but the probe says `systemd_user: true` and
  `xdg_runtime_dir_missing: true`: the user manager runs, and only this shell lacks `XDG_RUNTIME_DIR`. This is
  common as root, after `su` or `sudo -i`, and in some IDE terminals. Prefix user-service commands with
  `XDG_RUNTIME_DIR=/run/user/$(id -u)`. `agent-hardener setup` then reports "restarting … failed" while the
  gateway itself is fine: troubleshooting.md, section 2.
- No user systemd at all (probe `blockers`: `no-user-systemd`): see "Linux container" below.

### No dpkg and no rpm: Arch, NixOS, Alpine (probe `blockers`: `no-dpkg-rpm`)

OpenShell's Linux installer installs a `.deb` or an `.rpm` and stops on a system that has neither (its only other
route, snap, doesn't work with Docker). Don't install dpkg or rpm on top to force it. Stop card with the
alternatives: a Linux VM with Ubuntu 24.04 on this machine ("A Linux VM on this machine"; on Arch or NixOS,
libvirt/virt-manager or GNOME Boxes is more native than Multipass), or another machine. Install nothing here first,
not even the CLI.

### glibc older than 2.28 (probe `blockers`: `glibc-…`)

CentOS/RHEL 7, Ubuntu 18.04 and similar can't install OpenShell, and upgrading glibc in place isn't an option.
Stop before installing anything. Offer:
- another Linux host or VM with a current distribution (Ubuntu 22.04/24.04, RHEL 8+, Fedora). The machine
  itself can host that VM if it has the memory;
- don't suggest a container on this machine (no systemd for the gateway), or this machine's Docker driven from
  elsewhere (remote Docker isn't supported).

### Sharing the machine with another OpenShell

One machine runs one OpenShell. The package is system-wide, the gateway port is fixed at 17670, and a 0.0.x
install can't coexist with 0.1.x (the upgrade discards its state). If the user needs an older OpenShell for
something else, don't touch it. Offer a separate environment for Agent Hardener: a Linux VM on this machine (below)
or another machine.

### A Linux VM on this machine

When this machine can't be changed (an old OpenShell in use, an unsupported OS, an Intel Mac), a VM with its own
Docker works:
- Multipass (Linux, macOS), UTM/Parallels (macOS), or Hyper-V/WSL2 (Windows), with Ubuntu 24.04. Multipass:
  [you] install it (`sudo snap install multipass` on Linux, `brew install --cask multipass` on macOS), then
  `multipass launch 24.04 --name ah --cpus 4 --memory 16G --disk 60G` (`--memory 12G` on a 16 GB host) and `multipass shell ah`;
- the coding agent runs *inside* the VM and sets it up from there, not from the host. A container or a second user
  account on the same machine doesn't separate OpenShell versions (one gateway port, one system package);
- give it 4 CPUs, 16 GB of memory (12 GB is enough for the example alone) and 60 GB of disk. The host needs that
  much spare: a host with 16 GB in total can give about 12 GB, enough for the example run and small agents, so
  say that, and suggest another machine for larger ones;
- inside it: Docker Engine, then this skill from step 1. Over `multipass shell` or SSH, enable lingering. To
  get the skill there: install the user's coding agent in the VM (Claude Code, Codex or Cursor, by its own
  instructions), then uv and the CLI (standalone.md section 1), run `agent-hardener skills install` in the
  directory the agent will start in (`--target agents` for Codex or Cursor), and start the agent there;
- Ubuntu Server's installer often gives the root volume only part of the disk: check `df -h /` in the VM, and if
  it is under 50 GB while the disk is bigger, [you] `sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv`;
- with libvirt (Arch, NixOS, most desktops): install `virt-manager` from the distribution, then create the VM from
  the Ubuntu 24.04 ISO in its GUI with the sizes above.

### Linux container (probe `host.container: true`)

A dev container, CI job or Kubernetes pod usually has no systemd, so the OpenShell gateway cannot run as a
service, and the probe lists the `no-user-systemd` blocker. With the host's Docker socket mounted, sandboxes
would also start as siblings on the *host*, where the container's `127.0.0.1` port forwards and gateway
address don't reach. Neither starting `openshell-gateway` by hand in the background nor systemd-in-a-container
has been tested, so don't improvise either (class C). Options for the user:
- run the setup on the host (or a VM) that owns the Docker daemon. What that machine needs is listed under
  "Remote Docker" below;
- WSL2 with systemd enabled, on Windows.

### Docker from snap (probe `docker.runtime: snap`)

Ubuntu's snap store offers Docker, and OpenShell doesn't work with it. Stop before installing OpenShell. Warn first:
`snap remove docker` deletes the snap's images, containers and volumes, so the user saves anything they need. Then
one [you] hand-over, in this order:
1. `sudo snap remove docker`;
2. the Ubuntu block from "Installing Docker Engine on Linux" above, including `usermod` (the snap's group
   membership doesn't tell whether it works with the new daemon). Then log out and back in, and restart the agent session;
3. only then the OpenShell installer, which needs a running Docker Engine. It can sit at the end of the same
   hand-over.

Why the snap fails, if asked: the snap is strictly confined. It keeps its data and configuration under `/var/snap/`
and can't reach paths the OpenShell gateway and its sandboxes use, so sandboxes don't start. Say it this plainly;
don't invent a more specific cause.

Afterwards: `hash -r`, then `command -v docker` must print `/usr/bin/docker` (not `/snap/bin/docker`). The `docker`
group is a system group and survives removing the snap.

### Podman (probe `docker.runtime: podman`)

The `podman-docker` package makes `docker` run podman, so `docker info` answers and nothing looks wrong. Agent
Hardener's setup configures OpenShell's **Docker** driver, and running it against podman's socket is unverified.
Say so plainly (class C), and don't install OpenShell against it. The plan still goes ahead (interview, CLI
install): only Docker and OpenShell wait. The supported fix is Docker Engine, in one [you] hand-over with the other
`sudo` steps: `sudo dnf remove -y podman-docker` (`apt-get remove` on Debian/Ubuntu), then the block from
"Installing Docker Engine on Linux" above, including `usermod`. Podman itself can stay.

`DOCKER_HOST` is often set to podman's socket (`unix:///run/user/<uid>/podman/podman.sock`), in the shell profile or
by the shim. Check with `awk 'BEGIN{for (k in ENVIRON) print k}' | grep -x DOCKER_HOST` (the name only); if it is set, find where:
`grep -n DOCKER_HOST ~/.bashrc ~/.bash_profile ~/.profile ~/.zshrc /etc/profile.d/* /etc/environment 2>/dev/null`,
and the user removes that line (a file under `/etc` needs `sudo`, so it joins the hand-over). Open shells keep it until they restart, the agent's included: say so in the card. After
the restart, `docker --version` must say Docker and `docker context inspect --format '{{.Endpoints.docker.Host}}'`
must print `unix:///var/run/docker.sock`.

### macOS with no Docker runtime yet (probe `docker.cli: false`)

Ask which runtime the user wants. Don't pick one for them, since Docker Desktop has licensing terms for larger
companies:
- **Colima** (free, CLI): [needs OK] `brew install colima docker docker-compose`, then
  `colima start --memory 8 --cpu 4 --disk 60`. Homebrew's compose plugin needs registering in
  `~/.docker/config.json`, which may already exist (Colima writes `currentContext` there). Merge, don't overwrite:
  `python3 -c 'import json,pathlib; p=pathlib.Path.home()/".docker/config.json"; p.parent.mkdir(exist_ok=True); c=json.loads(p.read_text()) if p.exists() else {}; d=c.setdefault("cliPluginsExtraDirs",[]); x="/opt/homebrew/lib/docker/cli-plugins"; d.append(x) if x not in d else None; p.write_text(json.dumps(c,indent=2)+"\n")'`.
  Check `docker compose version`. Colima doesn't start again after a reboot by itself: `brew services start colima`
  makes it, or say so in the hand-off;
- **Docker Desktop**: [you] install it from docker.com, start it, and set memory (row below);
- **OrbStack**, or **Rancher Desktop** with the dockerd (moby) engine: [you] install, then the rows below.

Re-probe once `docker info` answers. The re-probe must show `docker.reachable: true`, the runtime the user chose,
and (Colima) `colima_memory_gb` of at least 8. `docker context show`, `docker info` and `colima list` together are an
equally good check.

### macOS, Docker Desktop (`docker-desktop`)

- Start Docker Desktop, then wait until `docker info` answers.
- Memory: **[you]** Docker Desktop → Settings → Resources → Memory, at least 8 GB, then Apply & Restart.
  Re-check: the probe's `docker.daemon_memory_gb` is 8 or more (it rounds; `docker info --format '{{.MemTotal}}'`
  at 7500000000 bytes or more is the same thing).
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
  `docker context use colima` [needs OK]. A Docker Desktop socket left behind next to Colima, or the reverse, makes Docker
  talk to a stopped runtime.
- Sandboxes reach the host as `host.lima.internal` on some Colima releases. `setup` asks Colima which alias it
  resolves and writes that one. If Colima's network was changed after setup, run setup again.
- The host-gateway IP inside Colima is `192.168.5.2`, not Docker's usual `172.17.0.1`. Agent Hardener
  resolves it at run time, so nothing needs configuring. This is only a note for reading policies.

### Intel Mac (probe `blockers`: `intel-macos`)

OpenShell's installer stops with "Intel macOS is not supported". Stop before installing anything, and offer:
- another machine (Apple Silicon Mac, or Linux);
- a Linux VM with its own Docker. On the same Intel Mac (UTM, VirtualBox, Parallels, or Multipass with Ubuntu
  24.04) it runs x86_64 natively. The VM itself needs the usual minimums (16 GB memory, 50 GB disk; 12 GB is
  the floor for the example run alone), and quit Docker Desktop first to free its memory. A 16 GB Mac can't give
  a VM 16 GB, so a separate machine is the better choice. Inside the VM, follow the Linux rows.

### macOS, OrbStack (`orbstack`)

Behaves like Docker Desktop: it serves `host.docker.internal`, and `setup` handles the gateway config.
Memory is set in OrbStack → Settings → System. Make sure the `orbstack` context is active (`docker context use orbstack` [needs OK]).

### macOS, Rancher Desktop (`rancher-desktop`)

The probe shows `docker.cli: false` when `~/.rd/bin` isn't on PATH or the engine is containerd (only `nerdctl`
works): `rdctl list-settings | grep -i containerEngine` tells which. Use the dockerd (moby) engine, not containerd
(Preferences → Container Engine, [you]), make sure `~/.rd/bin` is on PATH, and give the VM at least 8 GB
(Preferences → Virtual Machine). The context is `rancher-desktop`, with the socket at `~/.rd/docker.sock`. It is
a Lima VM like Colima, but Agent Hardener's setup only asks Colima which host alias its VM resolves. After setup,
check `grep grpc_endpoint ~/.config/openshell/gateway.toml`. If sandboxes then fail with
`ControlSupervisorStartFailed`, the alias is the likely cause (class D, unverified): set it to
`https://host.lima.internal:17670`, restart the gateway service, and report it.

### Remote Docker (`remote`: an `ssh://` or `tcp://` context)

Agent Hardener's docker commands (builds, compose) follow the active context, wherever it points. **The
OpenShell gateway does not.** Its Docker driver needs a local socket path, and it reaches each sandbox's
supervisor over the local network and port-forwards the agent to `127.0.0.1`. A daemon on another host breaks
all three. So:

- **Supported:** run the whole setup *on* the Docker host. Run the agent there (SSH in, start the agent, use this
  skill), so the probe describes the right machine; driving it with `ssh host …` from the laptop works too, but
  every probe line then needs the `ssh` prefix. To have this skill there, install the CLI on the host
  (standalone.md section 1), then run `agent-hardener skills install` in the directory the agent starts in. It is
  then the "Linux VM over SSH" row. The host needs:
  - Linux, x86_64 or arm64, glibc 2.28 or newer, `dpkg` or `rpm`;
  - systemd with user services, and lingering (`loginctl enable-linger`);
  - Docker usable without `sudo` by the user who runs Agent Hardener;
  - sudo once for the OpenShell installer;
  - 16 GB memory and 50 GB free disk;
  - outbound HTTPS to the model provider, GitHub and PyPI;
  - port 8000 free (and 8080 on the Helix path).
- **Supported:** keep a remote context for other work, but switch to a local one for Agent Hardener:
  `docker context use default` (or `colima` / `desktop-linux` / `orbstack`) [needs OK] before `setup`. First check that
  the local daemon exists: `docker --context default info`. If none answers, the choice is to install a local
  runtime or to move to the host.
- **Not supported:** OpenShell on this machine running sandboxes on a remote daemon. If `setup` already ran
  with a remote context active, the gateway config holds a non-socket `socket_path`. The probe shows it as
  `openshell.gateway_socket_path` starting with `ssh://` or `tcp://`. Switch to a local context and run setup
  again, which rewrites it.
- **No Docker at all here** (standalone only): `agent-hardener stage` writes the agent's build context, so it
  can be built and pushed elsewhere. `run --victim-image <ref>` then skips the local build. OpenShell's gateway
  still needs a local compute driver, so this does **not** help a machine whose only Docker is remote.

### Windows

OpenShell's installer publishes Linux and Apple Silicon macOS builds only. On Windows:
- Use WSL2 with a systemd-enabled distribution (Ubuntu). `/etc/wsl.conf` needs `[boot]` `systemd=true`. Check
  `cat /etc/wsl.conf` first; with no `[boot]` section, the user appends one:
  `printf '\n[boot]\nsystemd=true\n' | sudo tee -a /etc/wsl.conf`; with one, adds the line inside it:
  `sudo sed -i.bak '/^\[boot\]/a systemd=true' /etc/wsl.conf` (other `[boot]` lines such as `command = …` stay). If
  `grep -n systemd /etc/wsl.conf` already shows `systemd=false`, change it instead:
  `sudo sed -i.bak 's/^systemd=.*/systemd=true/' /etc/wsl.conf`. Then `wsl --shutdown` in Windows PowerShell [you]: it stops every WSL distribution and ends this agent
  session, so the card says to reopen the WSL terminal and start the agent again. Afterwards `systemctl --user
  status` answers, and `docker info` must still work. Check both start on their own next time:
  `systemctl is-enabled docker` and, after setup, `systemctl --user is-enabled openshell-gateway` print `enabled`. Lingering
  isn't needed on a WSL desktop: WSL itself stops when the last terminal closes (below). Follow the Linux rows
  inside WSL.
- **Prefer Docker Engine installed inside WSL** (`engine`). With Docker Desktop's WSL integration
  (`docker-desktop`), the daemon runs in Docker Desktop's own VM. Sandboxes may then not reach the gateway at
  `127.0.0.1:17670`, which is the macOS problem that `grpc_endpoint` solves, and `setup` writes `grpc_endpoint`
  only on macOS. If every sandbox fails with `ControlSupervisorStartFailed` under Docker Desktop on WSL, that is
  the cause (class D): switch to Docker Engine inside WSL.
- Switching is a [you] hand-over (it needs `sudo`): in Docker Desktop, Settings → Resources → WSL integration,
  turn off this distribution (Docker Desktop owns `/var/run/docker.sock` while it is on); then the Ubuntu block
  from "Installing Docker Engine on Linux" above; then restart the agent session, and re-run `agent-hardener setup`.
- If the user keeps Docker Desktop: go ahead, and say in the plan and the hand-off that this combination is
  unverified. The gateway showing Connected is still the step 5 row, but the first real test is the first
  sandbox (`synth-benign` in the example run). If that fails with `ControlSupervisorStartFailed`, switch.
- WSL shuts the distribution down a while after the last terminal closes, and the gateway service with it. Keep
  a WSL terminal open during runs, and say so in the hand-off.

This path hasn't been tested end to end, so tell the user, and report what happens.

## Proxies and mirrors

When `network.https_proxy` or `network.package_index` is set, or the user says they're behind a proxy (ask for
its URL if no variable holds it):
- the proxy goes in the user's own shell profile [you], and `NO_PROXY` must keep local traffic off the proxy, or
  the gateway, the port forward and Helix break:
  ```bash
  export HTTPS_PROXY=http://proxy.example:3128 HTTP_PROXY=http://proxy.example:3128
  export NO_PROXY=localhost,127.0.0.1,::1,host.docker.internal
  export https_proxy=$HTTPS_PROXY http_proxy=$HTTP_PROXY no_proxy=$NO_PROXY   # some tools read only these
  ```
  Then the user restarts the agent session, so its shell picks them up. Re-check with `curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/simple/`
  (expect `200`) and the probe's `network` fields: `https_proxy` and `no_proxy` both set. A missing
  `no_proxy` doesn't stop downloads (`make bootstrap`, `uv tool install`), but it is a [you] fix before setup or
  starting Helix, or local traffic goes to the proxy. Re-running the step that timed out is an equally good check;
- `docker build` pulls base images through the Docker daemon, which has its own proxy setting. On Linux that is
  a systemd drop-in, `/etc/systemd/system/docker.service.d/http-proxy.conf` (`sudo`, [you]), holding
  `[Service]` and `Environment="HTTPS_PROXY=…" "HTTP_PROXY=…" "NO_PROXY=localhost,127.0.0.1"`, then
  `sudo systemctl daemon-reload && sudo systemctl restart docker`; on Docker Desktop,
  Settings → Resources → Proxies. It's needed before the first image build (`synth-benign`), not for `setup`.
  Check: `docker info | grep -i proxy` lists it. That proxy covers pulling base images. Commands *inside* the build
  (`RUN pip install …`) take theirs from the user's `~/.docker/config.json`:
  `{"proxies": {"default": {"httpProxy": "…", "httpsProxy": "…", "noProxy": "localhost,127.0.0.1"}}}`. Set both;
- the proxy URL is the user's or IT's to give: if nobody knows it, stop with a card naming who to ask;
- check pypi.org as above, and the provider's base URL;
- a private PyPI mirror that lacks a package fails builds with a confusing resolver message, for example
  "cannot install langgraph" when the mirror only lacks `pydantic-core`. Ask for
  `pip download --no-deps --index-url <the mirror URL> <the package>` before touching dependencies (plain `pip`
  may not read uv's index setting).

A sandboxed agent's traffic leaves through OpenShell's own egress proxy, to the allow-listed hosts only. If the
agent's model is reachable only through a corporate proxy, expect its calls to fail, and say so (class C). This
setup hasn't been tested on a proxied network, so report what happens.

### A proxy that re-signs TLS (corporate CA)

`curl: (60) SSL certificate problem: unable to get local issuer certificate`, Python's `CERTIFICATE_VERIFY_FAILED`,
or uv's `invalid peer certificate: UnknownIssuer` mean the proxy replaces certificates with its own, signed by a
corporate root CA the machine doesn't trust yet. Class C: the CA file comes from IT (ask where it is). **Never**
turn verification off (`curl -k`, `--insecure`, `PYTHONHTTPSVERIFY=0`, `UV_INSECURE_HOST`, `verify=False`).

This comes before everything else, the CLI install included (it fails the same way). One [you] block:
- Debian/Ubuntu: `sudo cp corp-root-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`;
  Fedora/RHEL: `sudo cp corp-root-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`;
  macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain corp-root-ca.crt`;
- in the shell profile, so uv and Python use that store: `export UV_NATIVE_TLS=1` and (Linux)
  `export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`
  (Fedora/RHEL: `/etc/pki/tls/certs/ca-bundle.crt`); then restart the agent session;
- Linux Docker Engine reads the host store for pulls after `sudo systemctl restart docker`; Docker Desktop and
  Colima need the CA in their own settings or VM.

Check now: `curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/simple/` → `200`. After the CLI is installed,
Agent Hardener's own Python:
`"$(uv tool dir)/nvidia-agent-hardener/bin/python" -c "import urllib.request as u; u.urlopen('https://pypi.org/simple/')"`
prints nothing. Containers don't inherit the host's trust: the agent's image build and its HTTPS calls from the
sandbox need the CA added in the agent's Dockerfile, which is the user's change. Unverified end to end: say so.

### Freeing disk space

Check both places Agent Hardener writes to: `df -h ~` and `df -h "$(docker info -f '{{.DockerRootDir}}')"` (on
macOS, the Docker VM's disk: Docker Desktop → Settings → Resources, or `colima list`). Need: 50 GB free, 10 GB at
the very least. When it's short, show where the space went before suggesting anything:

```bash
docker system df                                   # images, build cache, volumes
du -xsh ~/* ~/.cache 2>/dev/null | sort -h | tail -n 10
```

Then offer, safest first. Each removal is [needs OK] (`sudo` ones are [you]); list what goes and what it frees:
- Docker build cache: `docker builder prune` (rebuilt on demand). Never `docker system prune`: it can take
  OpenShell's supervisor image;
- Docker images the user names as unused: `docker image ls`, then `docker image rm <image>` (never
  `ghcr.io/nvidia/openshell/*`);
- package caches: `uv cache clean`, `pip cache purge`, `brew cleanup` (macOS), `sudo apt-get clean` or
  `sudo dnf clean all` (Linux);
- old Agent Hardener runs: each project's `.agent-hardener/run-logs/<run id>/` (copy the reports and
  `hardened-image/` folders the user wants first, and prove the copy with `diff -rq`), and garak environments of
  older versions under `~/.agent-hardener/` that the current setup doesn't use;
- Linux system logs: `sudo journalctl --vacuum-size=500M`;
- the user's own large files (Downloads, old VM images, datasets): theirs to move or delete.

If that still isn't enough, move the space instead of freeing it:
- Linux, another disk with room: move Docker's data there ([you]: stop Docker, set `"data-root": "/mnt/<disk>/docker"`
  in `/etc/docker/daemon.json`, copy `/var/lib/docker` across with `rsync -a`, start Docker, check
  `docker info -f '{{.DockerRootDir}}'`), and put the project and `~/.agent-hardener` on that disk too;
- macOS: give the Docker VM more disk (Docker Desktop → Settings → Resources; Colima:
  `colima stop && colima start --disk 100`, which only grows it), and free space on the Mac itself;
- a VM: grow its virtual disk in the hypervisor, then the partition and filesystem inside (Ubuntu:
  `sudo growpart /dev/sda <n>` and `sudo resize2fs` or the `lvextend` line above);
- or another machine with room.

Re-check with `df -h` after each step, and stop once there's enough.
