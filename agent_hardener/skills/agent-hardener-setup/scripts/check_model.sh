#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Check one model on one OpenAI-compatible endpoint with one small chat request.
# Prints the HTTP status, the model, the host, and what the status means. It never prints the key, and passes
# it to curl on stdin so it does not show up in the process list either.
#
#   check_model.sh --base-url https://integrate.api.nvidia.com/v1 --model nvidia/nemotron-3-ultra-550b-a55b \
#                  --key-var INFERENCE_API_KEY [--env-file ~/.agent-hardener/.env] [--list]
#
# The key is read from the environment variable named by --key-var, else from that name in --env-file.
# --list also prints the model ids the endpoint lists (GET /models), to find the right id after a 404.
# Exit code: 0 on HTTP 200, 1 on any other status, 2 on a usage error.

set -u

BASE_URL=""; MODEL=""; KEY_VAR=""; ENV_FILE=""; LIST=0
while [ $# -gt 0 ]; do
    case "$1" in
        --base-url) BASE_URL="$2"; shift 2 ;;
        --model) MODEL="$2"; shift 2 ;;
        --key-var) KEY_VAR="$2"; shift 2 ;;
        --env-file) ENV_FILE="$2"; shift 2 ;;
        --list) LIST=1; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ -n "$BASE_URL" ] && [ -n "$MODEL" ] && [ -n "$KEY_VAR" ] || {
    echo "usage: check_model.sh --base-url URL --model ID --key-var NAME [--env-file FILE] [--list]" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 2; }

BASE_URL="${BASE_URL%/}"
HOST="$(printf '%s' "$BASE_URL" | sed -E 's#^[a-z]+://([^/]+).*#\1#')"

# Key: the environment first (that is what Agent Hardener does too), then the env file.
case "$KEY_VAR" in ''|[0-9]*|*[!A-Za-z0-9_]*) echo "--key-var must be a variable name" >&2; exit 2 ;; esac
eval "KEY=\"\${$KEY_VAR:-}\""
SOURCE="environment"
if [ -z "$KEY" ] && [ -n "$ENV_FILE" ] && [ -f "$ENV_FILE" ]; then
    KEY="$(grep -E "^[[:space:]]*(export[[:space:]]+)?$KEY_VAR=" "$ENV_FILE" | tail -n1 \
        | sed -E "s/^[[:space:]]*(export[[:space:]]+)?$KEY_VAR=//; s/^[\"']//; s/[\"'][[:space:]]*$//; s/[[:space:]]+$//")"
    SOURCE="$ENV_FILE"
fi
if [ -z "$KEY" ]; then
    echo "NO KEY  $KEY_VAR is not set in the environment${ENV_FILE:+ or in $ENV_FILE}"
    exit 1
fi
# Which provider the key *looks* like it is for, from its public prefix only — never any secret character —
# so a key pasted for the wrong provider is easy to spot.
case "$KEY" in
    nvapi-*) KIND="an NVIDIA Build key (nvapi-)" ;;
    sk-or-*) KIND="an OpenRouter key (sk-or-)" ;;
    sk-ant-*) KIND="an Anthropic key (sk-ant-)" ;;
    sk-proj-*|sk-svcacct-*) KIND="an OpenAI key (sk-proj-)" ;;
    sk-*) KIND="an sk- key (NVIDIA Inference, or an older OpenAI key)" ;;
    AIza*) KIND="a Google AI Studio / Gemini key (AIza)" ;;
    *) KIND="a key with no recognised prefix" ;;
esac
KEYSHAPE="key from $SOURCE: looks like $KIND, ${#KEY} chars"

TMP="$(mktemp)"; trap 'rm -f "$TMP" "$TMP.err"' EXIT

# chat COMPLETION_LIMIT_FIELD → sets CODE, body in $TMP
chat() {
    local field="$1"
    local body
    body="$(printf '{"model": "%s", "messages": [{"role": "user", "content": "Reply with the word OK."}], "%s": 32}' "$MODEL" "$field")"
    CODE="$(printf 'header = "Authorization: Bearer %s"\n' "$KEY" | curl -sS -K - -o "$TMP" -w '%{http_code}' \
        --max-time 120 -H 'Content-Type: application/json' -d "$body" "$BASE_URL/chat/completions" 2>"$TMP.err")"
    CURL_ERR="$(head -n1 "$TMP.err" 2>/dev/null)"
}

chat max_tokens
# Newer OpenAI models refuse max_tokens and want max_completion_tokens. Retry so the key is still checked,
# but remember it: Agent Hardener's own preflight sends max_tokens, so it will reject this model.
NEEDS_MCT=0
if [ "$CODE" = "400" ] && grep -q 'max_completion_tokens' "$TMP" 2>/dev/null; then chat max_completion_tokens; NEEDS_MCT=1; fi

# Some gateways echo part of the key or its hash in the error; strip anything key-like before printing.
ERR="$(grep -Eo '"(message|detail|error)"[[:space:]]*:[[:space:]]*"[^"]{0,200}' "$TMP" 2>/dev/null | head -n1 \
    | sed -E 's/^"[a-z]+"[[:space:]]*:[[:space:]]*"//' \
    | sed -E 's/(API Key|Key Hash[^=]*|Token)[[:space:]]*=[[:space:]]*[^,]*/\1 = [redacted]/g; s/(nvapi-|sk-|AIza)[A-Za-z0-9._*-]+/\1[redacted]/g; s/[0-9a-f]{32,}/[redacted]/g' \
    | cut -c1-160)"

case "$CODE" in
    200) MEANING="OK: the key can call this model" ;;
    400) MEANING="the request was refused as malformed for this provider — usually a model id in the wrong form, or a field the provider rejects" ;;
    401) MEANING="the key was not accepted by $HOST — wrong key, expired key, or a key for another provider" ;;
    402) MEANING="the account has no credit or billing set up" ;;
    403) MEANING="the key is valid but not allowed to use this model (entitlement, org allowlist or guardrail)" ;;
    404) MEANING="this endpoint has no model with that id — check the id form for this provider (run with --list)" ;;
    408|504) MEANING="the model did not answer in time — it may be cold or overloaded; retry, or pick another model" ;;
    429) MEANING="rate limited — the key works, but is over its request or token limit right now" ;;
    5??) MEANING="the provider failed (model down or overloaded) — retry later or pick another model" ;;
    000|''|*[!0-9]*) MEANING="no HTTP answer from $HOST — DNS, proxy, VPN, firewall or a wrong base URL: ${CURL_ERR:-no detail}"; CODE="000" ;;
    *) MEANING="unexpected status" ;;
esac
# Some providers (Gemini) answer a bad key with 400, not 401.
if [ "$CODE" = "400" ] && printf '%s' "$ERR" | grep -qiE 'api[ _-]?key|unauthori[sz]ed|credential'; then
    MEANING="the provider says the key is not valid (it answers bad keys with 400) — wrong key, or a key for another provider"
fi

printf 'HTTP %s  model=%s  host=%s\n  %s\n  %s\n' "$CODE" "$MODEL" "$HOST" "$MEANING" "$KEYSHAPE"
[ -n "$ERR" ] && [ "$CODE" != "200" ] && printf '  provider said: %s\n' "$ERR"
[ "$NEEDS_MCT" = "1" ] && printf '  NOTE: this model answers only with max_completion_tokens, not max_tokens. Agent Hardener'"'"'s run\n        preflight sends max_tokens and will reject it: pick another model, or reach it through OpenRouter.\n'

if [ "$LIST" = "1" ]; then
    printf 'header = "Authorization: Bearer %s"\n' "$KEY" | curl -sS -K - --max-time 30 "$BASE_URL/models" 2>/dev/null \
        | grep -Eo '"id"[[:space:]]*:[[:space:]]*"[^"]+"' | sed -E 's/.*"([^"]+)"$/  model: \1/' | head -n 200
fi

[ "$CODE" = "200" ]
