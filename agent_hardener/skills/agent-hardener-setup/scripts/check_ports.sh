#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# For each TCP port given (default: 8000 8080 17670), print whether something listens on it and, when it can
# be seen, which process. Read-only. Exit code 0 when every port is free, 1 otherwise.
#
#   check_ports.sh 8000 8080
#
# Expected holders: 17670 is the OpenShell gateway (that is correct), 8080 is NeMo Helix on the Helix path.

set -u
[ $# -eq 0 ] && set -- 8000 8080 17670
have() { command -v "$1" >/dev/null 2>&1; }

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
done
exit $busy
