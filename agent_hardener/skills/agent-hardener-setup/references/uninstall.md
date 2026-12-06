<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Removing Agent Hardener

Run the probe first, then list for the user what exists and what will go, and ask once [needs OK]. Two things to
point out before anything is deleted:
- `.agent-hardener/run-logs/` holds the results and the attacks that worked against their agent. Some users want
  to keep the reports or the `hardened-image/` bundles. Copy them first, then prove the copy with
  `diff -rq <original> <copy>` (no output) before deleting the original; a size alone doesn't prove it;
- `~/.agent-hardener/.env` holds their keys. Removing the file doesn't revoke them.

Remove in this order. Each later step depends on the earlier ones.

1. **Sandboxes, then providers**, while OpenShell still runs:
   ```bash
   openshell sandbox list --gateway auto-defender          # delete each: openshell sandbox delete <name> --gateway auto-defender
   openshell provider list --gateway auto-defender         # delete each: openshell provider delete <name> --gateway auto-defender
   ```
2. **Helix** (Helix path): `nemo services stop` from the checkout, then remove the checkout folder (`~/nemo-helix`)
   after the user confirms nothing local is needed. Secrets and manifests live in Helix's own data under that
   checkout, unless the services pointed elsewhere.
3. **Agent Hardener**: `uv tool uninstall nvidia-agent-hardener`, or remove the venv it was installed into. Then
   `rm -rf ~/.agent-hardener` (garak environment, key file) and each project's `.agent-hardener/` and
   `.claude/skills/agent-hardener*` and `./.agents/skills/agent-hardener*`. The example run's folders, `~/agent-hardener-example` and
   `~/agent-hardener-src`, go too if the user agrees (the example's results are under its `.agent-hardener/`).
4. **OpenShell**, only if nothing else uses it (ask: other projects may):
   - Linux: first `openshell sandbox list --gateway openshell` (the default gateway shares the service: its
     sandboxes go too, so they must be the user's to lose), then `systemctl --user disable --now openshell-gateway`, then [you] remove the package by its name (`dpkg -l | grep -i openshell`, or `rpm -qa | grep -i openshell`): `sudo apt remove <name>` (or
     `sudo dnf remove <name>`), then `rm -rf ~/.local/state/openshell ~/.config/openshell`;
   - macOS: `brew services stop nvidia/openshell/openshell && brew uninstall nvidia/openshell/openshell`, then
     `rm -rf "$(brew --prefix)/var/openshell" ~/.local/state/openshell ~/.config/openshell`;
   - OpenShell's other gateway: the installer also registers a default `openshell` gateway. Its sandboxes
     (`openshell sandbox list --gateway openshell`) belong to whatever else uses OpenShell: never delete them
     unless the user says they're theirs and unused;
   - the supervisor images: `docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep -i openshell`
     (catches untagged ones too), then `docker image rm <id>` for those (not a prune);
   - the Docker network the Linux driver created: `docker network rm openshell-docker`.
5. **Leave Docker, uv, Flox and lingering alone** unless the user asks. Other tools use them.

Check: `which openshell nemo agent-hardener` prints nothing for what was removed, `check_ports.sh 8000 8080 17670`
shows them free (17670 only if OpenShell was removed), `ls -d ~/.agent-hardener ~/.local/state/openshell ~/.config/openshell` finds nothing, and the
image and network listings above come back empty. Remind the user to revoke the API keys at their provider if they won't use them again.
