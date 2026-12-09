# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# Executed with sh -lc inside the Linux sandbox. Do not kill a port owner:
# it need not be the process that was launched for this service.
# Only the recorded PID and, when the launcher made it a process-group leader, the processes in its group
# are signalled: TERM first, then KILL once the grace period is spent.
set -eu
pid_file=$1
port=$2
remaining=$3
kill_grace=5
fail() { echo "$*" >&2; exit 1; }
[ -s "$pid_file" ] || fail "victim pid file missing: $pid_file"
pid=$(cat "$pid_file")
case "$pid" in ''|0*|1|????????*|*[!0-9]*) fail 'invalid victim PID' ;; esac
[ -r /proc/self/stat ] || fail 'cannot inspect process state'

# Print the live (not zombie) processes whose process group is $pid. The kernel does not reuse a PID while
# a group of that ID exists, so these are the launcher's group even after its leader has exited.
group_members() {
    for stat_file in /proc/[0-9]*/stat; do
        stat=$(cat "$stat_file" 2>/dev/null) || continue
        # After the comm field: state ppid pgrp ...
        # shellcheck disable=SC2086 # split the numeric fields on purpose
        set -- ${stat##*) }
        if [ "${3:-}" = "$pid" ] && [ "${1:-Z}" != Z ]; then
            member=${stat_file#/proc/}
            echo "${member%/stat}"
        fi
    done
}

signal_victim() {
    if [ -n "$(group_members)" ]; then
        # No "--": dash rejects it here, and every shell reads -SIG -PGID as a group signal.
        kill "-$1" "-$pid" 2>/dev/null || true
    fi
    if [ -d "/proc/$pid" ]; then
        kill "-$1" "$pid" 2>/dev/null || [ ! -d "/proc/$pid" ] || fail "cannot signal victim PID $pid"
    fi
}

signal_victim TERM
killed=false
while :; do
    running=false
    if [ -d "/proc/$pid" ]; then
        # A detached child can be exited but not yet reaped. Its comm can contain spaces or ')'.
        stat=$(cat "/proc/$pid/stat" 2>/dev/null) || [ ! -d "/proc/$pid" ] || fail "cannot inspect PID $pid"
        case "${stat##*) }" in ''|'Z '*) ;; *) running=true ;; esac
    fi
    if [ "$running" = false ] && [ -n "$(group_members)" ]; then running=true; fi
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
        if [ "$killed" = true ]; then
            echo "killed victim process $pid after it ignored TERM"
        else
            echo "stopped victim process $pid"
        fi
        exit 0
    fi
    if [ "$remaining" -le 0 ]; then
        # Our own processes outlived TERM: KILL them once. A listener left without one is not ours to kill.
        if [ "$running" = true ] && [ "$killed" = false ]; then
            echo "victim PID $pid still running after TERM; sending KILL" >&2
            signal_victim KILL
            killed=true
            remaining=$kill_grace
            continue
        fi
        fail "victim stop timed out (PID $pid running=$running, port ${port:-unset} listening=$listening)"
    fi
    remaining=$((remaining - 1))
    sleep 1
done
