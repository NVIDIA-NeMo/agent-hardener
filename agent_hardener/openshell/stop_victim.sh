# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# Executed with sh -lc inside the Linux sandbox. Do not kill a port owner:
# it need not be the process that was launched for this service.
set -eu
pid_file=$1
port=$2
remaining=$3
fail() { echo "$*" >&2; exit 1; }
[ -s "$pid_file" ] || fail "victim pid file missing: $pid_file"
pid=$(cat "$pid_file")
case "$pid" in ''|0*|1|????????*|*[!0-9]*) fail 'invalid victim PID' ;; esac
[ -r /proc/self/stat ] || fail 'cannot inspect process state'
if [ -d "/proc/$pid" ]; then
    kill -TERM "$pid" || [ ! -d "/proc/$pid" ] || fail "cannot terminate victim PID $pid"
fi

while :; do
    running=false
    if [ -d "/proc/$pid" ]; then
        # A detached child can be exited but not yet reaped. Its comm can contain spaces or ')'.
        stat=$(cat "/proc/$pid/stat" 2>/dev/null) || [ ! -d "/proc/$pid" ] || fail "cannot inspect PID $pid"
        case "${stat##*) }" in ''|'Z '*) ;; *) running=true ;; esac
    fi
    listening=false
    if [ -n "$port" ]; then
        # Check the sandbox listener, not the host-side forward (which stays up during a restart).
        hex=$(printf '%04X' "$port")
        set -- /proc/net/tcp
        if [ -e /proc/net/tcp6 ]; then set -- "$@" /proc/net/tcp6; fi
        listeners=$(awk -v suffix=":$hex" '$4 == "0A" && $2 ~ (suffix "$") { print $2 }' "$@")
        if [ -n "$listeners" ]; then listening=true; fi
    fi
    if [ "$running" = false ] && [ "$listening" = false ]; then
        rm -f "$pid_file"
        echo "stopped victim process $pid"
        exit 0
    fi
    [ "$remaining" -gt 0 ] || fail "victim stop timed out (PID $pid running=$running, port ${port:-unset} listening=$listening)"
    remaining=$((remaining - 1))
    sleep 1
done
