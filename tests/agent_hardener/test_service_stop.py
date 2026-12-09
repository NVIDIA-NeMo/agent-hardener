# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the sandbox stop command with a test-owned child, never a live sandbox."""

from __future__ import annotations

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
                assert result.returncode != 0
                assert "running=true" in result.stderr
                assert pid_file.exists()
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
