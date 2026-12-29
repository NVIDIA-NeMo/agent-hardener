<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# OpenShell: install, upgrade, connect

OpenShell runs the agent under test in a sandbox. It has two parts: the `openshell` CLI, and a **gateway
service** listening on `https://127.0.0.1:17670`. Agent Hardener uses a gateway registered under the name
`auto-defender`, which points at that same local service.

**Required version: OpenShell 0.1.6 or newer.** That is the release this Agent Hardener targets, and older
releases are refused. Once Agent Hardener is installed, it reports the version it needs itself: the probe's
`agent_hardener.openshell_pin`, or `agent-hardener setup`'s "older than the required" message. If the two
disagree with this file, trust the installed package. On the Helix path, before the checkout and its plugin exist,
install the version this file names; after `make bootstrap`, `nemo agent-hardener doctor` reports any mismatch.

## Decide what to do

From the probe (`openshell.*`). Don't ask the user which version they have or want: read it here, and install the
pinned one. Installing or upgrading to it is covered by the questionnaire's answers (SKILL.md, step 2); a yes is still
needed for deleting things: old state, sandboxes, or an install that something else uses.

| State | Action |
|---|---|
| `bin` is null | **Install.** |
| `installed_by_uv_tool: true` | **Replace** [needs OK]: a `uv tool install openshell` gives the CLI only, with no gateway service. Run `uv tool uninstall openshell`, `hash -r`, then Install. |
| `version` 0.0.x | **Migrate** [needs OK]: see below. A 0.0.x gateway database crashes a 0.1 gateway at startup. If the user still needs 0.0.x for something else, don't migrate: environments.md, "Sharing the machine with another OpenShell". |
| `version` 0.1.x but older than required | **Upgrade** [auto]; deleting sandboxes first, or restarting the service under another gateway's sandboxes, is [needs OK]. |
| `version` newer than required | Don't downgrade: another project may need it. Run setup: it warns and continues with an untested version. Say it's untested, in the plan and the hand-off. If something then fails in OpenShell itself, the choices are the user's: the pinned version (which affects their other projects) or a separate VM |
| current, `auto_defender_connected: false` | **Connect**: below. |
| current, `auto_defender_connected: true` and `gateway_config: true` with a local `gateway_socket_path` | Nothing to do. |
| connected, but `gateway_socket_path` starts with `ssh://` or `tcp://` | Setup ran with a remote Docker context active. "Connected" proves nothing here: switch to a local context (environments.md, "Remote Docker"), then re-run setup. |
| current and connected, but `gateway_config: false` or no `auto-defender` | Run Agent Hardener's setup (below): it writes the gateway config and registers `auto-defender`. |

## Platform limits, from the installer

- **macOS on Apple Silicon only.** The installer stops with "Intel macOS is not supported". On an Intel Mac,
  say so plainly (class C): the options are another machine, or a Linux VM that has its own Docker.
- **Linux needs glibc 2.28 or newer** and `dpkg` or `rpm`. It installs a `.deb` or `.rpm`, plus a systemd *user*
  service named `openshell-gateway`.
- On Linux the installer runs the package manager as root (`sudo`). Check `sudo -n true 2>/dev/null && echo yes`
  (it never prompts):
  - `yes`, or you are root: you may run the installer yourself;
  - otherwise, hand the command to the user to run in their own terminal [you], together with any other `sudo`
    step the plan needs (`loginctl enable-linger`, `usermod -aG docker`), so they do it once.

  On macOS the installer uses Homebrew, without `sudo`: run it yourself.
- Don't use `OPENSHELL_INSTALL_METHOD=snap`. Snap installs can't pin a release, and the Docker snap is not
  compatible with OpenShell.

## Install or upgrade

```bash
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | OPENSHELL_VERSION=v0.1.6 sh   # the package's pin: use the probe's agent_hardener.openshell_pin (it includes the v)
```

Expected on Linux: it ends with `openshell status reports connected`. On macOS it ends with Homebrew starting the
`nvidia/openshell/openshell` service. Either way it registers its own gateway as `openshell` and makes it the
active one. That's harmless: Agent Hardener always names `auto-defender`. Then:

```bash
hash -r
openshell --version          # 0.1.6 (or newer)
openshell status             # Status: Connected
```

Upgrading from an older 0.1.x: the same command. Delete stale Agent Hardener sandboxes first
(`openshell sandbox list --gateway <name>` for each gateway in the probe's `openshell.gateways`, then, after the user's OK,
`openshell sandbox delete <name> --gateway auto-defender`). They are disposable, and runs recreate them. Other
gateways' sandboxes belong to something else, yet the shared service restarts under them too: if any exist, the
user decides whether the upgrade can go ahead.

After any upgrade, re-run Agent Hardener's setup (`agent-hardener setup`, or `nemo agent-hardener setup` on the
Helix path), so `auto-defender` and the gateway config match the new release.

On macOS the gateway is a Homebrew service: `brew services restart nvidia/openshell/openshell` restarts it. On
Linux: `systemctl --user restart openshell-gateway`.

## Migrate from 0.0.x

Everything here deletes state, so ask once, and list what will go: every sandbox, the old gateway, and its state
directory. The cleanup has to use the **old** CLI, because `gateway destroy` no longer exists after 0.0.37.

```bash
openshell gateway list                                   # note every gateway name
openshell sandbox delete --all --gateway <name>          # for each gateway
openshell gateway destroy                                # old CLI only, see below
```

`gateway destroy` acts on the active gateway. With more than one, run it once per gateway: select each one
first (`openshell gateway select <name>`, as the old CLI's help shows), then destroy. If selecting fails, go on:
removing the state directory below clears whatever is left.

Then remove the old install.

macOS:

```bash
brew services stop nvidia/openshell/openshell; brew uninstall nvidia/openshell/openshell
rm -f ~/.local/bin/openshell ~/.local/bin/openshell-gateway
rm -rf "$(brew --prefix)/var/openshell" ~/.local/state/openshell
```

Linux:

```bash
systemctl --user disable --now openshell-gateway
dpkg -l | grep -i openshell          # or rpm -qa | grep -i openshell; then [you]: sudo apt remove / sudo dnf remove <package>
uv tool uninstall openshell 2>/dev/null; rm -f ~/.local/bin/openshell ~/.local/bin/openshell-gateway
rm -rf ~/.local/state/openshell
```

Check that `which openshell` prints nothing, then Install. If the installer still refuses with "manual
cleanup is required before upgrading", the cleanup above is done, so re-run it with
`OPENSHELL_ACK_BREAKING_UPGRADE=1` added next to `OPENSHELL_VERSION=…`.

## Connect the `auto-defender` gateway

Don't register it by hand. Agent Hardener's setup:
- points the gateway at the active Docker context's socket (in `~/.config/openshell/gateway.toml`);
- adds `grpc_endpoint` on macOS;
- creates the `openshell-docker` network on Linux;
- restarts the service;
- registers `auto-defender`.

| Path | Command |
|---|---|
| standalone | `agent-hardener setup` |
| Helix | `nemo agent-hardener setup` |

Expected: `OpenShell gateway 'auto-defender' ready.` Check:

```bash
openshell status --gateway auto-defender     # Gateway: auto-defender … Status: Connected
```

Setup can't do it all when:

| Setup says | Do |
|---|---|
| `restarting the openshell-gateway user service failed … Failed to connect to bus` | this shell lacks `XDG_RUNTIME_DIR` (probe `xdg_runtime_dir_missing: true`). `XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user restart openshell-gateway`, then check `Connected` again. If `~/.config/openshell/gateway.toml` existed before setup and its `socket_path` didn't change, no restart is needed at all. If setup created the file (probe `gateway_config: false` before), the config changed: restart |
| `restarting the openshell-gateway user service failed` (other errors) | Linux: `systemctl --user restart openshell-gateway`; then `journalctl --user -u openshell-gateway -n 50` if it won't stay up. |
| `systemd not found` | the gateway can't run as a service here (class C; see environments.md, "Linux container", or "Windows" on WSL) |
| `Could not resolve the Docker socket` | Docker isn't answering, or no context is active: environments.md |
| `Gateway not connected yet` | wait 30 s and check again; then read the service log. A crash right after an upgrade from 0.0.x means old state is left: Migrate. |

## Keep it working

- **Over SSH**, the user service stops at logout unless lingering is on: `sudo loginctl enable-linger $USER`
  (tagged as in environments.md, "Linux VM over SSH").
- **After a reboot**, the service comes back only if it is enabled: `systemctl --user is-enabled
  openshell-gateway` must print `enabled`; if not, `systemctl --user enable --now openshell-gateway` [auto].
  With lingering on, it then starts at boot without a login. On macOS, `brew services list` shows it `started`.
- **Never `docker system prune`.** The sandbox supervisor image (`ghcr.io/nvidia/openshell/supervisor:<version>`)
  is pulled once. Prune removes it, and every sandbox create then fails with `No such image`. Fix:
  `docker pull ghcr.io/nvidia/openshell/supervisor:<installed version>`.
- **Changing Docker runtime** (Desktop ↔ Colima, a new Colima profile, rootless): run setup again, so the
  gateway follows the new socket.
- A gateway that answers `UNIMPLEMENTED` is older than the CLI: restart the service after an upgrade, or
  re-run the installer.
