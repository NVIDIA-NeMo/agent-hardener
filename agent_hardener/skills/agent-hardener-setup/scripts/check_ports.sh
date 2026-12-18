#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# For each TCP port given (default: 8000 8080 17670), print whether something listens on it and, when it can
# be seen, which process. Read-only. Exit code 0 when every port is free, 1 otherwise.
#
#   check_ports.sh 8000 8080
#   check_ports.sh --suggest 8000 8080 17670   # also name the nearest free port for each busy one
#
# Expected holders: 17670 is the OpenShell gateway (that is correct), 8080 is NeMo Helix on the Helix path.

set -u
SUGGEST=0
[ "${1:-}" = "--suggest" ] && { SUGGEST=1; shift; }
[ $# -eq 0 ] && set -- 8000 8080 17670
have() { command -v "$1" >/dev/null 2>&1; }

# macOS only: lsof without root sees only your own sockets, and there is no ss, but netstat lists every user's
# listening sockets, and with -v names the process. Prints "<name> <pid>" ("? ?" when this netstat names none),
# or nothing when nothing listens on TCP port $1.
netstat_owner() {
    { [ "$(uname -s)" = Darwin ] && have netstat; } || return 0
    netstat -anv -p tcp 2>/dev/null | awk -v p="$1" '
        $6 == "LISTEN" { n = split($4, a, "."); if (a[n] != p) next
            for (i = 7; i <= NF; i++) if ($i ~ /^[^:]+:[0-9]+$/) { k = split($i, b, ":"); print b[1], b[k]; exit }
            print "? ?"; exit }'
}

# True when something listens on TCP port $1.
listening() {
    if have lsof; then lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1 && return 0; fi
    if have ss; then [ -n "$(ss -ltnH "sport = :$1" 2>/dev/null)" ] && return 0; fi
    [ -n "$(netstat_owner "$1")" ]
}

# The nearest free port above $1 (up to 100 tries), skipping the other default ports.
next_free() {
    p=$(($1 + 1)); end=$(($1 + 100))
    while [ "$p" -le "$end" ]; do
        case "$p" in 8000|8080|17670) ;; *) listening "$p" || { echo "$p"; return; } ;; esac
        p=$((p + 1))
    done
}

# A port forward belongs to a war-game still in progress when an Agent Hardener command is running.
# Shells whose command line merely mentions it (`sh -c '… agent-hardener run …'`) don't count.
ACTIVE_AH="$(ps -eo args= 2>/dev/null | grep -Ev '^(/[^ ]*/)?(ba|da|z)?sh -c|grep' \
    | grep -E 'agent-hardener[^ ]* (run|synth-benign|up)( |$)|nemo agent-hardener (run|synth-benign)' | head -n1 | cut -c1-120)"

busy=0
for port in "$@"; do
    owner=""; pid=""
    if have lsof; then
        line="$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR==2 {print $1" "$2}')"
        [ -n "$line" ] && owner="${line% *}" && pid="${line#* }"
    fi
    if [ -z "$owner" ] && have ss; then
        line="$(ss -ltnpH "sport = :$port" 2>/dev/null | head -n1)"
        if [ -n "$line" ]; then
            owner="$(printf '%s' "$line" | grep -Eo 'users:\(\("[^"]+"' | sed -E 's/users:\(\("//')"
            pid="$(printf '%s' "$line" | grep -Eo 'pid=[0-9]+' | head -n1 | cut -d= -f2)"
            [ -z "$owner" ] && owner="(unknown — run 'sudo ss -ltnp' to see the owner)"
        fi
    fi
    if [ -z "$owner" ]; then
        # Held by root or another user, which lsof can't see without root (macOS).
        line="$(netstat_owner "$port")"
        if [ -n "$line" ]; then
            owner="${line% *}" pid="${line#* }"
            [ "$owner" = "?" ] && owner="(unknown — run 'sudo lsof -nP -iTCP:$port -sTCP:LISTEN' to see the owner)" pid=""
        fi
    fi
    if [ -z "$owner" ]; then
        printf '%-6s free\n' "$port"
        continue
    fi
    busy=1
    cmd=""
    [ -n "$pid" ] && cmd="$(ps -o args= -p "$pid" 2>/dev/null | cut -c1-160)"
    hint=""
    case "$cmd" in
        *openshell*forward*|*"openshell"*"port-forward"*|*ssh-proxy*--sandbox*)
            if [ -n "$ACTIVE_AH" ]; then hint="the port forward of a war-game in progress ($ACTIVE_AH)"
            else hint="a leftover OpenShell port forward (no Agent Hardener command is running)"; fi ;;
        *openshell-gateway*|*openshell*gateway*) hint="the OpenShell gateway" ;;
        *"nemo services"*|*nemo_platform*|*nhx*) hint="NeMo Helix services" ;;
        *agent-hardener*) hint="another Agent Hardener command (a war-game in progress?)" ;;
        *docker-proxy*|*com.docker*|*vpnkit*|*limactl*|*colima*) hint="a Docker container publishing this port ('docker ps' shows which)" ;;
    esac
    printf '%-6s busy  process=%s pid=%s%s\n' "$port" "$owner" "${pid:-?}" "${hint:+  ← $hint}"
    [ -n "$cmd" ] && printf '       cmd: %s\n' "$cmd"
    if [ "$SUGGEST" = 1 ] && [ "$hint" != "the OpenShell gateway" ]; then
        if [ "$port" = 17670 ]; then
            printf '       suggest: none (Agent Hardener registers the gateway at 127.0.0.1:17670; free this port instead)\n'
        else
            alt="$(next_free "$port")"
            printf '       suggest: %s\n' "${alt:-no free port in $((port + 1))-$((port + 100))}"
        fi
    fi
done
exit $busy
