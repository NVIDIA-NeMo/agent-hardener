#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Read-only probe of everything an Agent Hardener setup depends on. Prints one JSON object on stdout.
# Changes nothing, installs nothing, never prints a secret value (only variable names from env files).
# Works with macOS's bash 3.2 and Linux. Every external call is time-bounded where a timeout tool exists.

set -u

PORTS="${AH_SETUP_PORTS:-8000 8080 17670}"
ENV_FILE="${AH_SETUP_ENV_FILE:-$HOME/.agent-hardener/.env}"

# ── helpers ──────────────────────────────────────────────────────────────────────────────────────────
have() { command -v "$1" >/dev/null 2>&1; }

if have timeout; then TO="timeout"; elif have gtimeout; then TO="gtimeout"; else TO=""; fi
# run_t SECONDS cmd...: run with a timeout when one is available; stdout only, stderr dropped.
run_t() {
    local secs="$1"; shift
    if [ -n "$TO" ]; then "$TO" "$secs" "$@" 2>/dev/null; else "$@" 2>/dev/null; fi
}

# JSON string escape (backslash, quote, control chars → space).
js() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
str() { if [ -z "$1" ]; then printf 'null'; else printf '"%s"' "$(js "$1")"; fi; }
bool() { if [ "$1" = "1" ]; then printf 'true'; else printf 'false'; fi; }
num() { case "$1" in ''|*[!0-9]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }

first_version() { grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1; }

# gateway_status [openshell status args]: the value of the "Status:" row, lowercased ("connected",
# "not connected", …), or nothing when the command fails. The whole field, as gateway.py reads it: a substring
# search would take "Not Connected" or a "Last Connected:" row for connected.
ESC="$(printf '\033')"
gateway_status() {
    local out
    out="$(run_t 15 openshell status "$@")" || return 0
    printf '%s\n' "$out" | sed "s/${ESC}\[[0-9;]*m//g" | awk '
        { line = $0; i = index(line, ":"); if (!i) next
          name = tolower(substr(line, 1, i - 1)); gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
          if (name != "status") next
          value = tolower(substr(line, i + 1)); gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
          print value; exit }'
}

# ── host ─────────────────────────────────────────────────────────────────────────────────────────────
OS="$(uname -s)"; ARCH="$(uname -m)"
MEM_GB=""; DISK_GB=""
if [ "$OS" = "Darwin" ]; then
    bytes="$(sysctl -n hw.memsize 2>/dev/null)"; [ -n "$bytes" ] && MEM_GB=$((bytes / 1073741824))
    OS_VERSION="$(sw_vers -productVersion 2>/dev/null)"
else
    kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null)"; [ -n "$kb" ] && MEM_GB=$(((kb + 524288) / 1048576))
    OS_VERSION="$( (. /etc/os-release 2>/dev/null && printf '%s %s' "$ID" "$VERSION_ID") )"
fi
DISK_GB="$(df -Pk "$HOME" 2>/dev/null | awk 'NR==2 {print int($4/1048576)}')"
WSL=0; grep -qi microsoft /proc/version 2>/dev/null && WSL=1
GLIBC=""
if [ "$OS" = "Linux" ]; then
    GLIBC="$( (getconf GNU_LIBC_VERSION 2>/dev/null || ldd --version 2>/dev/null | head -n1) | grep -Eo '[0-9]+\.[0-9]+' | head -n1)"
fi
CONTAINER=0
if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qE '(docker|kubepods|containerd|lxc)' /proc/1/cgroup 2>/dev/null; then
    CONTAINER=1
fi
SSH_SESSION=0; [ -n "${SSH_CONNECTION:-}" ] && SSH_SESSION=1

# ── docker ───────────────────────────────────────────────────────────────────────────────────────────
D_CLI=0; D_CONTEXT=""; D_ENDPOINT=""; D_REACHABLE=0; D_ERROR=""; D_RUNTIME="unknown"; D_MEM_GB=""; D_SERVER=""
D_ROOTLESS=0; D_COMPOSE=""; D_CONTEXTS=""
if have docker; then
    D_CLI=1
    D_CONTEXT="$(run_t 10 docker context show)"
    D_ENDPOINT="${DOCKER_HOST:-$(run_t 10 docker context inspect --format '{{.Endpoints.docker.Host}}')}"
    info="$(if [ -n "$TO" ]; then "$TO" 20 docker info --format '{{.ServerVersion}}|{{.MemTotal}}|{{.OperatingSystem}}|{{.SecurityOptions}}' 2>&1; else docker info --format '{{.ServerVersion}}|{{.MemTotal}}|{{.OperatingSystem}}|{{.SecurityOptions}}' 2>&1; fi)"
    rc=$?
    if [ $rc -eq 0 ] && [ -n "$info" ] && ! printf '%s' "$info" | grep -qiE 'error|cannot connect|permission denied'; then
        D_REACHABLE=1
        D_SERVER="$(printf '%s' "$info" | cut -d'|' -f1)"
        memb="$(printf '%s' "$info" | cut -d'|' -f2)"
        case "$memb" in ''|*[!0-9]*) ;; *) D_MEM_GB=$(((memb + 536870912) / 1073741824)) ;; esac
        osline="$(printf '%s' "$info" | cut -d'|' -f3)"
        printf '%s' "$info" | cut -d'|' -f4 | grep -q rootless && D_ROOTLESS=1
    else
        D_ERROR="$(printf '%s' "$info" | grep -iE 'error|cannot|permission|denied|timed out' | head -n1)"
        [ -z "$D_ERROR" ] && [ $rc -eq 124 ] && D_ERROR="docker info timed out after 20s"
        osline=""
    fi
    case "$D_ENDPOINT" in
        *colima*) D_RUNTIME="colima" ;;
        *snap.docker*|*/snap/docker/*) D_RUNTIME="snap" ;;
        *orbstack*) D_RUNTIME="orbstack" ;;
        *rancher-desktop*|*.rd/*) D_RUNTIME="rancher-desktop" ;;
        *docker-desktop*|*/.docker/run/docker.sock|*/.docker/desktop/*) D_RUNTIME="docker-desktop" ;;
        ssh://*|tcp://*) D_RUNTIME="remote" ;;
        unix:///run/user/*) D_RUNTIME="rootless" ;;
        unix:///var/run/docker.sock|unix:///run/docker.sock)
            if printf '%s' "$osline" | grep -qi 'docker desktop'; then D_RUNTIME="docker-desktop"; else D_RUNTIME="engine"; fi ;;
    esac
    [ "$D_ROOTLESS" = "1" ] && [ "$D_RUNTIME" = "engine" ] && D_RUNTIME="rootless"
    run_t 10 docker --version | grep -qi podman && D_RUNTIME="podman"
    if run_t 10 docker compose version >/dev/null; then D_COMPOSE="plugin"; elif have docker-compose; then D_COMPOSE="standalone"; fi
    # Every context, so a working one that isn't active (rootless, colima, …) is visible.
    D_CONTEXTS="$(run_t 10 docker context ls --format '{{.Name}}={{.DockerEndpoint}}' | tr '\n' ' ' | sed 's/ *$//')"
fi
ROOTLESS_SOCKET=0; [ -S "/run/user/$(id -u)/docker.sock" ] && ROOTLESS_SOCKET=1
D_GROUP=0; id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker && D_GROUP=1
COLIMA_MEM_GB=""
if have colima; then
    COLIMA_MEM_GB="$(run_t 10 colima list --json 2>/dev/null | grep -Eo '"memory":[0-9]+' | head -n1 | grep -Eo '[0-9]+')"
    case "$COLIMA_MEM_GB" in ''|*[!0-9]*) COLIMA_MEM_GB="" ;; *) [ "$COLIMA_MEM_GB" -gt 1024 ] && COLIMA_MEM_GB=$((COLIMA_MEM_GB / 1073741824)) ;; esac
fi

# ── openshell ────────────────────────────────────────────────────────────────────────────────────────
OS_BIN=""; OS_VER=""; OS_UVTOOL=0; OS_GW_CONNECTED=0; OS_GW_DEFAULT_CONNECTED=0; OS_GATEWAYS=""; OS_GW_CONFIG=0
OS_GW_SOCKET=""; OS_GW_GRPC=""; OS_SERVICE=""; OS_SANDBOXES=""
if have openshell; then
    OS_BIN="$(command -v openshell)"
    real="$(readlink "$OS_BIN" 2>/dev/null || true)"
    case "$OS_BIN $real" in *uv/tools*) OS_UVTOOL=1 ;; esac
    OS_VER="$(run_t 10 openshell --version | first_version)"
    [ "$(gateway_status --gateway auto-defender)" = "connected" ] && OS_GW_CONNECTED=1
    [ "$(gateway_status)" = "connected" ] && OS_GW_DEFAULT_CONNECTED=1
    # Rows look like "* auto-defender  https://…" — the "*" marks the active gateway.
    OS_SANDBOXES="$(run_t 15 openshell sandbox list --gateway auto-defender | grep -cE '^[[:space:]]*ah-|Ready|Provisioning')"
    OS_GATEWAYS="$(run_t 15 openshell gateway list | awk 'NR>1 { if ($1 == "*") print $2"(active)"; else print $1 }' | tr '\n' ' ' | sed 's/ *$//')"
fi
GW_TOML="$HOME/.config/openshell/gateway.toml"
if [ -f "$GW_TOML" ]; then
    OS_GW_CONFIG=1
    OS_GW_SOCKET="$(grep -E '^[[:space:]]*socket_path' "$GW_TOML" | head -n1 | sed -E 's/.*=[[:space:]]*"?([^"]*)"?.*/\1/')"
    OS_GW_GRPC="$(grep -E '^[[:space:]]*grpc_endpoint' "$GW_TOML" | head -n1 | sed -E 's/.*=[[:space:]]*"?([^"]*)"?.*/\1/')"
fi
if [ "$OS" = "Darwin" ]; then
    have brew && OS_SERVICE="$(run_t 15 brew services list | awk '/openshell/ {print $2}' | head -n1)"
elif have systemctl; then
    OS_SERVICE="$(XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" run_t 10 systemctl --user is-active openshell-gateway)"
fi
SUPERVISOR_IMAGE=""
if [ -n "$OS_VER" ] && [ "$D_REACHABLE" = "1" ]; then
    if run_t 10 docker image inspect "ghcr.io/nvidia/openshell/supervisor:$OS_VER" >/dev/null; then SUPERVISOR_IMAGE="present"; else SUPERVISOR_IMAGE="missing"; fi
fi
OS_OLD_STATE=0
[ -d "$HOME/.local/state/openshell" ] && [ -n "$OS_VER" ] && case "$OS_VER" in 0.0.*) OS_OLD_STATE=1 ;; esac

# ── linux service manager ────────────────────────────────────────────────────────────────────────────
SYSTEMD_USER=0; LINGER=""; XDG_MISSING=0
if [ "$OS" = "Linux" ] && have systemctl; then
    if run_t 5 systemctl --user show-environment >/dev/null; then
        SYSTEMD_USER=1
    elif [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$(id -u)" ] \
        && XDG_RUNTIME_DIR="/run/user/$(id -u)" run_t 5 systemctl --user show-environment >/dev/null; then
        # The user manager runs, but this shell lacks XDG_RUNTIME_DIR: `systemctl --user` needs it exported.
        SYSTEMD_USER=1; XDG_MISSING=1
    fi
fi
if have loginctl; then LINGER="$(run_t 5 loginctl show-user "$(id -un)" -p Linger | cut -d= -f2)"; fi

# ── python / uv / helix / agent-hardener ─────────────────────────────────────────────────────────────
UV_VER=""; have uv && UV_VER="$(run_t 10 uv --version | first_version)"
# Whether sudo works without a password prompt (-n never prompts): decides who runs the OpenShell installer.
SUDO="none"; if [ "$(id -u)" = "0" ]; then SUDO="root"; elif have sudo; then
    if sudo -n true 2>/dev/null; then SUDO="passwordless"; else SUDO="password"; fi; fi
PY_VER=""; have python3 && PY_VER="$(run_t 5 python3 --version | first_version)"
MISE=0; have mise && MISE=1
NEMO_BIN=""; NEMO_KIND=""; NEMO_PLUGIN=0; HELIX_CHECKOUTS=""
# Bootstrapped Helix checkouts in the usual places. With mise, `nemo` is on PATH only in a shell that activated
# it, so a checkout off PATH still counts: missing it here means cloning a second one.
for d in "$HOME"/nemo-helix "$HOME"/nemo-helix-* "$HOME"/*/nemo-helix "$HOME"/*/nemo-helix-*; do
    [ -x "$d/.venv/bin/nemo" ] && HELIX_CHECKOUTS="${HELIX_CHECKOUTS:+$HELIX_CHECKOUTS }$d"
done
if have nemo; then
    NEMO_BIN="$(command -v nemo)"
elif [ -n "$HELIX_CHECKOUTS" ]; then
    NEMO_BIN="${HELIX_CHECKOUTS%% *}/.venv/bin/nemo"
fi
if [ -n "$NEMO_BIN" ]; then
    case "$NEMO_BIN" in */.venv/bin/nemo) NEMO_KIND="source" ;; *) NEMO_KIND="other" ;; esac
    run_t 30 "$NEMO_BIN" agent-hardener --help | grep -q doctor && NEMO_PLUGIN=1
    [ "$NEMO_KIND" = "other" ] && [ "$NEMO_PLUGIN" = "0" ] && NEMO_KIND="pypi"
fi
HELIX_READY=""
if have curl; then HELIX_READY="$(run_t 5 curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/health/ready)"; fi
AH_BIN=""; AH_VER=""; AH_OPENSHELL_PIN=""
if have agent-hardener; then
    AH_BIN="$(command -v agent-hardener)"
    ah_py="$(head -n1 "$AH_BIN" 2>/dev/null | sed -n 's/^#!\(.*python[0-9.]*\)$/\1/p')"
    if [ -n "$ah_py" ] && [ -x "$ah_py" ]; then
        AH_VER="$(run_t 10 "$ah_py" -c 'import importlib.metadata as m; print(m.version("nvidia-agent-hardener"))')"
        AH_OPENSHELL_PIN="$(run_t 10 "$ah_py" -c 'from agent_hardener.openshell.gateway import OPENSHELL_VERSION as v; print(v)')"
    fi
fi
GARAK_VENV=0; [ -x "$HOME/.agent-hardener/garak-venv/bin/python" ] && GARAK_VENV=1
# State left by `sudo agent-hardener …` is root-owned and breaks the normal user's runs.
STATE_ROOT=0
if [ "$(id -u)" != "0" ] && [ -e "$HOME/.agent-hardener" ] && [ "$(stat -c %u "$HOME/.agent-hardener" 2>/dev/null || stat -f %u "$HOME/.agent-hardener" 2>/dev/null)" = "0" ]; then STATE_ROOT=1; fi
ENV_KEYS=""
[ -f "$ENV_FILE" ] && ENV_KEYS="$(grep -E '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=' "$ENV_FILE" | sed -E 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/\2/' | grep -E '^[A-Za-z_][A-Za-z0-9_]*$' | tr '\n' ' ' | sed 's/ *$//')"
ENV_EMPTY_KEYS=""
[ -f "$ENV_FILE" ] && ENV_EMPTY_KEYS="$(grep -E '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=[[:space:]]*("")?[[:space:]]*$' "$ENV_FILE" | sed -E 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=.*/\2/' | tr '\n' ' ' | sed 's/ *$//')"
SHELL_MODEL_VARS="$(env | grep -Eo '^(AGENT_HARDENER_[A-Z_]+|GARAK_[A-Z_]+|INFERENCE_API_KEY|NIM_API_KEY|NHX_BASE_URL)=' | tr -d '=' | tr '\n' ' ' | sed 's/ *$//')"

# ── ports ────────────────────────────────────────────────────────────────────────────────────────────
port_owner() {
    local p="$1" out=""
    if have lsof; then out="$(run_t 5 lsof -nP -iTCP:"$p" -sTCP:LISTEN | awk 'NR==2 {print $1" pid="$2}')"; fi
    if [ -z "$out" ] && have ss; then
        out="$(run_t 5 ss -ltnpH "sport = :$p" | head -n1 | grep -Eo 'users:\(\("[^"]+",pid=[0-9]+' | sed -E 's/users:\(\("([^"]+)",pid=([0-9]+)/\1 pid=\2/')"
        [ -z "$out" ] && run_t 5 ss -ltnH "sport = :$p" | grep -q . && out="(in use; owner not visible without sudo)"
    fi
    # macOS: lsof without root sees only your own sockets, and there is no ss. netstat lists every user's
    # listening sockets, and with -v names the process.
    if [ -z "$out" ] && [ "$OS" = "Darwin" ] && have netstat; then
        out="$(run_t 5 netstat -anv -p tcp | awk -v p="$p" '
            $6 == "LISTEN" { n = split($4, a, "."); if (a[n] != p) next
                for (i = 7; i <= NF; i++) if ($i ~ /^[^:]+:[0-9]+$/) { k = split($i, b, ":"); print b[1] " pid=" b[k]; exit }
                print "(in use; owner not visible without sudo)"; exit }')"
    fi
    printf '%s' "$out"
}

# ── blockers: platform facts no install can fix ───────────────────────────────────────────────────────
BLOCKERS=""
add_blocker() { BLOCKERS="${BLOCKERS:+$BLOCKERS, }\"$1\""; }
[ "$OS" = "Darwin" ] && [ "$ARCH" = "x86_64" ] && add_blocker "intel-macos: OpenShell publishes no Intel macOS build"
if [ -n "$GLIBC" ]; then
    major="${GLIBC%%.*}"; minor="${GLIBC#*.}"
    if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 28 ]; }; then
        add_blocker "glibc-$GLIBC: OpenShell's Linux packages need glibc 2.28 or newer"
    fi
fi
if [ "$OS" = "Linux" ] && [ "$SYSTEMD_USER" = "0" ] && [ -z "$OS_SERVICE" ]; then
    if [ "$WSL" = "1" ]; then add_blocker "no-user-systemd: fixable in place on WSL, enable systemd in /etc/wsl.conf"
    else add_blocker "no-user-systemd: the OpenShell gateway runs as a systemd user service"; fi
fi
case "$D_ENDPOINT" in ssh://*|tcp://*) add_blocker "remote-docker: the OpenShell gateway needs a local Docker daemon" ;; esac
# OpenShell's Linux installer installs a .deb or an .rpm; without dpkg or rpm (Arch, NixOS, Alpine) it stops.
if [ "$OS" = "Linux" ] && ! have dpkg && ! have rpm && [ -z "$OS_BIN" ]; then
    add_blocker "no-dpkg-rpm: OpenShell's Linux installer ships only .deb and .rpm packages"
fi

# ── emit ─────────────────────────────────────────────────────────────────────────────────────────────
printf '{\n'
printf '  "blockers": [%s],\n' "$BLOCKERS"
printf '  "host": {"os": %s, "os_version": %s, "arch": %s, "glibc": %s, "container": %s, "memory_gb": %s, "free_disk_gb": %s, "wsl": %s, "ssh_session": %s},\n' \
    "$(str "$OS")" "$(str "$OS_VERSION")" "$(str "$ARCH")" "$(str "$GLIBC")" "$(bool $CONTAINER)" "$(num "$MEM_GB")" "$(num "$DISK_GB")" "$(bool $WSL)" "$(bool $SSH_SESSION)"
printf '  "docker": {"cli": %s, "context": %s, "endpoint": %s, "runtime": %s, "reachable": %s, "error": %s, "server_version": %s, "daemon_memory_gb": %s, "colima_memory_gb": %s, "user_in_docker_group": %s, "compose": %s, "all_contexts": %s, "rootless_socket_exists": %s},\n' \
    "$(bool $D_CLI)" "$(str "$D_CONTEXT")" "$(str "$D_ENDPOINT")" "$(str "$D_RUNTIME")" "$(bool $D_REACHABLE)" "$(str "$D_ERROR")" \
    "$(str "$D_SERVER")" "$(num "$D_MEM_GB")" "$(num "$COLIMA_MEM_GB")" "$(bool $D_GROUP)" "$(str "$D_COMPOSE")" \
    "$(str "$D_CONTEXTS")" "$(bool $ROOTLESS_SOCKET)"
printf '  "openshell": {"bin": %s, "version": %s, "installed_by_uv_tool": %s, "gateways": %s, "auto_defender_connected": %s, "default_gateway_connected": %s, "service_state": %s, "gateway_config": %s, "gateway_socket_path": %s, "gateway_grpc_endpoint": %s, "old_0_0_state": %s, "supervisor_image": %s, "auto_defender_sandboxes": %s},\n' \
    "$(str "$OS_BIN")" "$(str "$OS_VER")" "$(bool $OS_UVTOOL)" "$(str "$OS_GATEWAYS")" "$(bool $OS_GW_CONNECTED)" "$(bool $OS_GW_DEFAULT_CONNECTED)" \
    "$(str "$OS_SERVICE")" "$(bool $OS_GW_CONFIG)" "$(str "$OS_GW_SOCKET")" "$(str "$OS_GW_GRPC")" "$(bool $OS_OLD_STATE)" \
    "$(str "$SUPERVISOR_IMAGE")" "$(num "$OS_SANDBOXES")"
printf '  "linux_services": {"systemd_user": %s, "xdg_runtime_dir_missing": %s, "linger": %s},\n' \
    "$(bool $SYSTEMD_USER)" "$(bool $XDG_MISSING)" "$(str "$LINGER")"
printf '  "tools": {"uv": %s, "python3": %s, "mise": %s, "curl": %s, "git": %s, "sudo": %s},\n' \
    "$(str "$UV_VER")" "$(str "$PY_VER")" "$(bool $MISE)" "$(have curl && echo true || echo false)" "$(have git && echo true || echo false)" \
    "$(str "$SUDO")"
printf '  "helix": {"nemo_bin": %s, "install_kind": %s, "agent_hardener_plugin": %s, "checkouts": [%s], "health_ready_http": %s},\n' \
    "$(str "$NEMO_BIN")" "$(str "$NEMO_KIND")" "$(bool $NEMO_PLUGIN)" \
    "$(sep=""; for d in $HELIX_CHECKOUTS; do printf '%s%s' "$sep" "$(str "$d")"; sep=", "; done)" "$(str "$HELIX_READY")"
printf '  "agent_hardener": {"bin": %s, "version": %s, "openshell_pin": %s, "garak_venv": %s, "env_file": %s, "env_file_keys": %s, "env_file_empty_keys": %s, "shell_exports": %s, "state_owned_by_root": %s},\n' \
    "$(str "$AH_BIN")" "$(str "$AH_VER")" "$(str "$AH_OPENSHELL_PIN")" "$(bool $GARAK_VENV)" "$(str "$ENV_FILE")" \
    "$(str "$ENV_KEYS")" "$(str "$ENV_EMPTY_KEYS")" "$(str "$SHELL_MODEL_VARS")" "$(bool $STATE_ROOT)"
printf '  "ports": {'
sep=""
for p in $PORTS; do
    owner="$(port_owner "$p")"
    if [ -z "$owner" ]; then printf '%s"%s": "free"' "$sep" "$p"; else printf '%s"%s": %s' "$sep" "$p" "$(str "$owner")"; fi
    sep=", "
done
printf '},\n'
# Proxy URLs can carry user:password — mask it.
mask() { printf '%s' "$1" | sed -E 's#//[^@/]*@#//***@#'; }
# A private package index (uv, pip): installs then resolve only what the mirror carries.
PKG_INDEX="${UV_INDEX_URL:-${UV_DEFAULT_INDEX:-${PIP_INDEX_URL:-}}}"
[ -z "$PKG_INDEX" ] && [ -f "$HOME/.config/uv/uv.toml" ] && PKG_INDEX="$(grep -Eo 'url *= *"[^"]+"' "$HOME/.config/uv/uv.toml" | head -n1 | sed -E 's/.*"([^"]+)"/\1/')"
[ -z "$PKG_INDEX" ] && [ -f "$HOME/.config/pip/pip.conf" ] && PKG_INDEX="$(sed -n 's/^ *index-url *= *//p' "$HOME/.config/pip/pip.conf" | head -n1)"
printf '  "network": {"http_proxy": %s, "https_proxy": %s, "no_proxy": %s, "package_index": %s}\n' \
    "$(str "$(mask "${HTTP_PROXY:-${http_proxy:-}}")")" "$(str "$(mask "${HTTPS_PROXY:-${https_proxy:-}}")")" \
    "$(str "${NO_PROXY:-${no_proxy:-}}")" "$(str "$(mask "$PKG_INDEX")")"
printf '}\n'
