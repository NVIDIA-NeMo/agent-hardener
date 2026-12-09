# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Victim-process lifecycle inside the sandbox (mixed into :class:`OpenShellLifecycle`).

Start (with a detached launcher + transient-failure retry), stop, and restart the victim. Composed
as a mixin because these methods share the lifecycle's command executor, ``config``, exec helper, and
health polling.
"""

from __future__ import annotations

import logging
import shlex
import time
from pathlib import Path
from typing import TYPE_CHECKING

from agent_hardener.openshell.config import OpenShellCommandResult
from agent_hardener.openshell.support import combine_results, is_transient_start_failure

if TYPE_CHECKING:
    from agent_hardener.openshell.command import OpenShellCommandExecutor
    from agent_hardener.openshell.config import OpenShellConfig

logger = logging.getLogger("agent_hardener.session")


class VictimMixin:
    """Start/stop/restart the configured victim process inside the sandbox."""

    # Provided by OpenShellLifecycle (the concrete class this mixin is composed into).
    config: OpenShellConfig
    _exec: OpenShellCommandExecutor

    def start_victim(self) -> OpenShellCommandResult:
        """Start the victim process inside the sandbox, retrying transient supervisor relay failures."""
        command = self._start_command_args()
        command_text = shlex.join([self.config.openshell_bin, *command])
        prefix = f"victim start command: {command_text}"
        logger.info("victim start command sandbox=%s command=%s", self.config.sandbox, command_text)
        deadline = time.monotonic() + min(self.config.health_timeout, 45.0)
        last_result = OpenShellCommandResult(ok=False, command=[self.config.openshell_bin, *command], output=prefix)
        while True:
            raw_result = self._exec.run(command)
            output = f"{prefix}\n{raw_result.output}".strip()
            last_result = OpenShellCommandResult(ok=raw_result.ok, command=raw_result.command, output=output)
            if raw_result.ok:
                return last_result
            if not is_transient_start_failure(raw_result.output):
                return last_result
            if time.monotonic() >= deadline:
                return last_result
            time.sleep(2)

    def stop_victim(self) -> OpenShellCommandResult:
        """Stop the victim process started by start_victim."""
        if not self.config.start_command:
            return OpenShellCommandResult(ok=True, command=[], output="no victim start command configured")
        port = (self.config.forward or "").rpartition(":")[2]
        if self.config.forward and not (
            len(port) <= 5 and port.isascii() and port.isdecimal() and 0 < int(port) <= 65535
        ):
            return OpenShellCommandResult(ok=False, command=[], output="invalid victim forward port")
        script = Path(__file__).with_name("stop_victim.sh").read_text(encoding="utf-8")
        pid_file = "/tmp/agent.pid"  # noqa: S108 - sandbox path shared with the launcher, not a host temp file
        return self._exec.run(self._sandbox_exec_args(script, "sh", pid_file, str(int(port)) if port else "", "10"))

    def restart_victim(self, wait_for_health: bool = True) -> OpenShellCommandResult:
        """Restart the configured victim process inside an existing sandbox."""
        results = [self.stop_victim()]
        if not results[-1].ok:
            return combine_results(results)

        if self.config.start_command:
            results.append(self.start_victim())
        if results[-1].ok and wait_for_health and self.config.health_url:
            results.append(self.wait_for_health())
        return combine_results(results)

    def _start_command_args(self) -> list[str]:
        """Return a sandbox-exec command that leaves the victim running after exec exits."""
        launcher = (
            "startup_log=/tmp/agent.startup.log; "
            "app_log=/tmp/agent.log; "
            "pid_file=/tmp/agent.pid; "
            '{ echo "victim launcher started"; date; echo "command: $1"; } > "$startup_log" 2>&1; '
            # Lead a new process group, so stop can signal the processes the command forks (the server a
            # wrapper script starts), not just the PID recorded here. A background job of this
            # non-interactive shell is never a group leader, so setsid does not fork and the PID still holds.
            "launch=; if command -v setsid >/dev/null 2>&1; then launch=setsid; fi; "
            'nohup $launch sh -lc "exec $1" >> "$app_log" 2>&1 </dev/null & '
            'pid=$!; echo "$pid" > "$pid_file"; echo "pid=$pid" >> "$startup_log"; '
            "sleep 1; "
            'if [ -f "$app_log" ]; then '
            'tail -80 "$app_log" >> "$startup_log" 2>&1; '
            "else "
            'echo "app log missing after launch" >> "$startup_log"; '
            "fi"
        )
        return self._sandbox_exec_args(launcher, "sh", self.config.start_command or "")
