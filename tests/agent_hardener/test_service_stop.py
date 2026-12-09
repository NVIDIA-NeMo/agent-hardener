# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the sandbox stop command with a test-owned child, never a live sandbox."""

from __future__ import annotations

import contextlib
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from agent_hardener.openshell import _victim

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sandbox script uses Linux procfs")
_SCRIPT = Path(_victim.__file__).with_name("stop_victim.sh")


@pytest.mark.parametrize(("foreign_listener", "grace"), [(False, 3), (True, 3), (False, 0)])
def test_waits_for_exit_and_listener_release(tmp_path: Path, foreign_listener: bool, grace: int) -> None:
    # In one case the child owns the listener; in the other it cannot release the parent's listener.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        child = """
import signal, sys, time

def stop(*_):
    time.sleep(1.2)
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
print('ready', flush=True)
signal.pause()
"""
        proc = subprocess.Popen(  # noqa: S603 - test-owned child
            [sys.executable, "-c", child], stdout=subprocess.PIPE, pass_fds=(listener.fileno(),)
        )
        try:
            assert proc.stdout is not None
            assert proc.stdout.readline() == b"ready\n"
            if not foreign_listener:
                listener.close()
            pid_file = tmp_path / "agent.pid"
            pid_file.write_text(str(proc.pid))
            result = subprocess.run(  # noqa: S603 - checked-in script, isolated PID file
                ["/bin/sh", _SCRIPT, pid_file, str(port), str(grace)],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if not grace:
                # TERM was not honoured within the grace period, so the stop escalated to KILL.
                assert result.returncode == 0, result.stderr
                assert "sending KILL" in result.stderr
                assert proc.wait(timeout=2) == -signal.SIGKILL
                assert not pid_file.exists()
                return
            assert proc.poll() == 0
            if foreign_listener:
                assert result.returncode != 0
                assert "listening=true" in result.stderr
                assert pid_file.exists()
            else:
                assert result.returncode == 0, result.stderr
                assert not pid_file.exists()
                with socket.socket() as replacement:
                    replacement.bind(("127.0.0.1", port))
        finally:
            proc.kill()
            proc.wait()
            if proc.stdout:
                proc.stdout.close()


_SERVER = """
import signal, socket, sys

port, ignore_term = int(sys.argv[1]), sys.argv[2] == "1"
signal.signal(signal.SIGTERM, signal.SIG_IGN if ignore_term else lambda *_: sys.exit(0))
server = socket.socket()
server.bind(("127.0.0.1", port))
server.listen()
print("ready", flush=True)
while True:
    signal.pause()
"""


def _live_group_members(pgid: int) -> list[int]:
    members = []
    for stat_file in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = stat_file.read_text().rpartition(") ")[2].split()
        except OSError:
            continue
        if fields[2] == str(pgid) and fields[0] != "Z":
            members.append(int(stat_file.parent.name))
    return members


@pytest.mark.parametrize("ignore_term", [False, True])
def test_stops_the_server_a_wrapper_forked(tmp_path: Path, ignore_term: bool) -> None:
    """NVBug 7215064: the recorded PID is a wrapper script; the server it forked holds the port.

    The launcher makes the recorded PID a process-group leader (setsid; start_new_session here), so the stop
    signals the whole group and, when TERM is ignored, escalates to KILL, freeing the port for the restart.
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    wrapper = '"$1" -c "$2" "$3" "$4"; echo wrapper done'
    proc = subprocess.Popen(  # noqa: S603 - test-owned wrapper and server
        ["/bin/sh", "-c", wrapper, "sh", sys.executable, _SERVER, str(port), "1" if ignore_term else "0"],
        stdout=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline() == b"ready\n"
        assert len(_live_group_members(proc.pid)) == 2  # the wrapper and the server it forked
        pid_file = tmp_path / "agent.pid"
        pid_file.write_text(str(proc.pid))
        result = subprocess.run(  # noqa: S603 - checked-in script, isolated PID file
            ["/bin/sh", _SCRIPT, pid_file, str(port), "2"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert ("sending KILL" in result.stderr) is ignore_term
        assert not pid_file.exists()
        assert _live_group_members(proc.pid) == []
        with socket.socket() as replacement:
            replacement.bind(("127.0.0.1", port))
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        if proc.stdout:
            proc.stdout.close()
