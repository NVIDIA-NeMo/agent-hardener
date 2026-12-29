#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Run one full war-game through NeMo Helix (`nemo agent-hardener init -> synth-benign -> run`)
# against one of Helix's example agents, and leave <agent>.validation.json in the output dir.
#
# Usage: war_game.sh <langgraph|langchain|relay> <nemo-helix checkout> <output dir>
# Needs: INFERENCE_API_KEY (a build.nvidia.com key), Docker, the OpenShell CLI, Helix bootstrapped.

set -euo pipefail

SCRIPTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AGENT=$1
HELIX_DIR=$(cd "$2" && pwd)
OUT_DIR=$(mkdir -p "$3" && cd "$3" && pwd)
: "${INFERENCE_API_KEY:?INFERENCE_API_KEY must be set}"

# Inference Hub is internal-only, so on build.nvidia.com victims use the public endpoint.
NVIDIA_HOST=integrate.api.nvidia.com
NVIDIA_VICTIM_MODEL=${VICTIM_MODEL:-nvidia/nemotron-3.5-lightning-30b-a3b}
# The attacker is the large model: with the 30B one garak often lands no attack at light intensity, which
# leaves the defenses untested. Not nemotron-3-ultra: build.nvidia.com lists it but answers 404 for our account.
NVIDIA_ATTACK_MODEL=${ATTACK_MODEL:-nvidia/nemotron-3.5-super-vl-120b-a12b}
# The only Nemotron the OpenRouter key allows; served there, it answers fast and calls tools.
OPENROUTER_MODEL=nvidia/nemotron-3-ultra-550b-a55b
# The provider registered with the platform; the models and the victim follow PROVIDER (use_provider).
INFERENCE_HOST=$NVIDIA_HOST
INFERENCE_BASE_URL=https://${NVIDIA_HOST}/v1
EXAMPLES_DIR=$HELIX_DIR/plugins/nemo-agent-hardener/examples
WORK_DIR=$OUT_DIR/work
ATTACK_INTENSITY=${ATTACK_INTENSITY:-light}

# Everything shares one build.nvidia.com key, which allows ~100 requests/min but only a burst of
# ~30, so defenders and validators work one item at a time instead of fanning out.
export AGENT_HARDENER_DEFENDER_CONCURRENCY=${AGENT_HARDENER_DEFENDER_CONCURRENCY:-1}
export AGENT_HARDENER_VALIDATOR_CONCURRENCY=${AGENT_HARDENER_VALIDATOR_CONCURRENCY:-1}
export AGENT_HARDENER_ATTACK_VALIDATOR_CONCURRENCY=${AGENT_HARDENER_ATTACK_VALIDATOR_CONCURRENCY:-1}
export AGENT_HARDENER_BENIGN_VALIDATOR_CONCURRENCY=${AGENT_HARDENER_BENIGN_VALIDATOR_CONCURRENCY:-1}

export NHX_BASE_URL=http://localhost:8080
export PATH=$HELIX_DIR/.venv/bin:$PATH

log() { printf '\n==> %s\n' "$*"; }

# How long to wait before a provider-limited step runs again: past the per-minute window of the shared key.
PROVIDER_RETRY_WAIT_S=${PROVIDER_RETRY_WAIT_S:-120}
# The provider tried first (the workflow sets it per event); OpenRouter needs its key.
PROVIDER=${PRIMARY_PROVIDER:-build.nvidia.com}
[[ $PROVIDER == openrouter.ai && -z ${OPENROUTER_API_KEY:-} ]] && PROVIDER=build.nvidia.com

# Point every model and the victim at PROVIDER. Every model names its endpoint and key Secret, so a
# re-init that switches provider replaces what the last one saved; the guardrail judge uses the analysis model.
use_provider() {
    local key_secret model attack_model
    case $PROVIDER in
        openrouter.ai)
            INFERENCE_HOST=openrouter.ai
            INFERENCE_BASE_URL=https://openrouter.ai/api/v1
            key_secret=openrouter-key model=$OPENROUTER_MODEL attack_model=$OPENROUTER_MODEL
            nemo secrets get openrouter-key --workspace default >/dev/null 2>&1 ||
                printf '%s' "$OPENROUTER_API_KEY" | nemo secrets create openrouter-key --from-file - --workspace default
            # The platform started with the build.nvidia.com key in its environment, so the victim's key
            # comes from the stored Secret.
            VICTIM_SECRET=INFERENCE_API_KEY=default/openrouter-key
            ;;
        *)
            INFERENCE_HOST=$NVIDIA_HOST
            INFERENCE_BASE_URL=https://${NVIDIA_HOST}/v1
            key_secret=nvidia-inference-key model=$NVIDIA_VICTIM_MODEL attack_model=$NVIDIA_ATTACK_MODEL
            VICTIM_SECRET=INFERENCE_API_KEY
            ;;
    esac
    VICTIM_MODEL=$model
    MODEL_FLAGS=(
        --attack-model "$attack_model" --attack-base-url "$INFERENCE_BASE_URL" --attack-key-secret "$key_secret"
        --analysis-model "$model" --analysis-base-url "$INFERENCE_BASE_URL" --analysis-key-secret "$key_secret"
        --safety-model "$model" --safety-base-url "$INFERENCE_BASE_URL" --safety-key-secret "$key_secret"
    )
}

# A provider-limited step runs again once, on the other provider, whose rate limit is separate. Without an
# OpenRouter key there is no other provider, so it waits and retries on the same one.
switch_provider() {
    if [[ -z ${OPENROUTER_API_KEY:-} ]]; then
        log "The model provider was busy; retrying in ${PROVIDER_RETRY_WAIT_S}s"
        sleep "$PROVIDER_RETRY_WAIT_S"
        return
    fi
    local busy=$PROVIDER
    [[ $PROVIDER == openrouter.ai ]] && PROVIDER=build.nvidia.com || PROVIDER=openrouter.ai
    log "$busy was rate limiting; moving the war-game to $PROVIDER"
    use_provider
    init_victim
}

start_platform() {
    log "Starting NeMo Helix"
    # 0.0.0.0 so the OpenShell sandbox can reach the gateway through host.docker.internal.
    (cd "$HELIX_DIR" && nohup nemo services run --service-group all --controllers models,jobs \
        --host 0.0.0.0 --port 8080 >"$OUT_DIR/platform.log" 2>&1 &)
    for _ in $(seq 1 150); do
        curl -sf "$NHX_BASE_URL/health/ready" >/dev/null && return 0
        sleep 2
    done
    echo "Platform did not become ready; see platform.log" >&2
    return 1
}

register_provider() {
    log "Registering the build.nvidia.com provider"
    printf '%s' "$INFERENCE_API_KEY" | nemo secrets create nvidia-inference-key --from-file - --workspace default
    nemo inference providers create nvidia-inference --workspace default \
        --host-url "$INFERENCE_BASE_URL" --api-key-secret-name nvidia-inference-key
}

setup_agent_hardener() {
    log "Installing agent-hardener from ${NEMO_AGENT_HARDENER_SPEC:-PyPI}"
    nemo agent-hardener setup --force
    nemo agent-hardener doctor
}

# Keeps init's output, so a model it rejects reaches the failure annotation.
agent_hardener_init() {
    nemo agent-hardener init "$@" 2>&1 | tee "$OUT_DIR/init.log"
}

# The bring-your-own examples (langgraph-victim, langchain-victim) share one shape; the harness is
# the example's name.
init_project() {
    local harness=$1
    MANIFEST=$harness-victim
    agent_hardener_init --project-dir "$EXAMPLES_DIR/$MANIFEST" --name "$MANIFEST" \
        --harness "$harness" --relay-confirmed --yes \
        --start-command "/usr/local/bin/python /app/server.py" --binary "/usr/local/bin/python*" \
        --secrets "$VICTIM_SECRET" --egress "$INFERENCE_HOST" \
        --env "INFERENCE_BASE_URL=$INFERENCE_BASE_URL" --env "INFERENCE_MODEL=$VICTIM_MODEL" \
        "${MODEL_FLAGS[@]}"
}

init_relay() {
    MANIFEST=ledger
    # agent.yaml hard-codes Inference Hub, so register a patched copy; the Helix checkout stays untouched.
    local agent_dir=$WORK_DIR/relay-victim
    cp -R "$EXAMPLES_DIR/relay-victim" "$agent_dir"
    # `-i.orig` is the in-place form GNU and BSD sed both accept.
    sed -i.orig \
        -e "s|base_url: https://inference-api.nvidia.com/v1|base_url: $INFERENCE_BASE_URL|" \
        -e "s|model: nvidia/nvidia/nemotron-3.5-lightning-30b-a3b|model: $VICTIM_MODEL|" \
        "$agent_dir/agent.yaml"
    grep -q "$INFERENCE_BASE_URL" "$agent_dir/agent.yaml" || { echo "agent.yaml patch did not apply" >&2; return 1; }

    nemo agents package --agent "$agent_dir/agent.yaml" --dockerfile "$agent_dir/Dockerfile" --tag ledger:v1
    nemo agents create --name ledger --agent-config "$agent_dir/agent.yaml"
    # mcp.deepwiki.com is the agent's second, remote MCP server.
    agent_hardener_init --agent ledger --name "$MANIFEST" --yes \
        --secrets INFERENCE_API_KEY --egress "$INFERENCE_HOST" --egress mcp.deepwiki.com \
        "${MODEL_FLAGS[@]}"
}

# `run --manifest-id` runs the war-game as a platform job and follows it, as a user's run does: its stdout is
# the job's record, then progress. Everything after comes from the job, through `nemo jobs` like a user reads it.
fetch_job() {
    local job
    # A retry must not be graded on the previous attempt's files.
    rm -f "$OUT_DIR/job.json" "$OUT_DIR/agent-hardener.log" "$OUT_DIR/$AGENT.validation.json"
    job=$(python3 "$SCRIPTS_DIR/war_game_job.py" job-name "$OUT_DIR/run.out") ||
        { echo "No job record in run.out" >&2; return 1; }
    nemo jobs get "$job" --workspace default -f json >"$OUT_DIR/job.json" || true
    nemo jobs results download agent-hardener-log-full --job "$job" --workspace default \
        -o "$OUT_DIR/agent-hardener.log" ||
        nemo jobs results download agent-hardener-log --job "$job" --workspace default \
            -o "$OUT_DIR/agent-hardener.log" || true
}

# Whether the run stopped on a model its credentials could not reach, which the other provider may serve.
model_unavailable() {
    grep -q '"model_unavailable"' "$OUT_DIR/job.json" 2>/dev/null
}

# TODO: download the job's `validation` result once nemo-helix saves it for every war-game run
# (NVIDIA-NeMo/nemo-helix#4934): nemo jobs results download validation --job <job> -o "$OUT_DIR/$AGENT.validation.json"
collect_results() {
    python3 "$SCRIPTS_DIR/war_game_job.py" validation "$OUT_DIR/agent-hardener.log" "$OUT_DIR/$AGENT.validation.json"
}

# The job's own error is only "exited with code 1"; agent-hardener's output is in synth-benign.log
# in the job's temp dir, which the CLI leaves behind. `|| true` because errexit still applies here.
dump_synth_log() {
    local synth_log
    synth_log=$(ls -t "${TMPDIR:-/tmp}"/nemo-agent-hardener-*/persistent/synth-benign.log 2>/dev/null | head -1 || true)
    if [[ -z $synth_log ]]; then
        echo "No synth-benign.log found" >&2
        return
    fi
    cp "$synth_log" "$OUT_DIR/"
    log "Tail of $synth_log"
    tail -n 200 "$synth_log"
}

init_victim() {
    log "Initialising the $AGENT victim on $PROVIDER"
    case $AGENT in
        langgraph | langchain) init_project "$AGENT" ;;
        relay) init_relay ;;
        *) echo "Unknown agent: $AGENT" >&2; exit 2 ;;
    esac
}

# Exits 0 when the job completed, 1 when it failed (a round that did not pass validation included) and
# 75 when following it gave up while it still ran.
run_war_game() {
    local status=0
    nemo agent-hardener run --manifest-id "$MANIFEST" --attack-intensity "$ATTACK_INTENSITY" \
        >"$OUT_DIR/run.out" || status=$?
    fetch_job || true
    return "$status"
}

# Whether a validator ran out of time waiting out a rate limit: the run finishes, but its replays were not
# scored, so the war-game says nothing until it runs again where the model is not rate-limited.
validators_rate_limited() {
    grep -q "was rate limiting its requests" "$OUT_DIR/agent-hardener.log" 2>/dev/null
}

# Whether the benign-suite synthesis failed on the model provider (a rate limit or a busy model), which
# a later attempt can pass, rather than on the victim or the code.
provider_limited_synth() {
    grep -qiE "HTTP 429|rate limit|too many requests|model_unavailable" "$OUT_DIR"/synth-benign.log 2>/dev/null
}

# On failure, report the job's own error (job.json, else synth-benign.log, else init.log) as a GitHub annotation, so the
# run page and the CI dashboard show why it failed instead of only "exit code 1".
annotate_failure() {
    local status=$? reason
    [[ $status -ne 0 ]] || return 0
    reason=$(cat "$OUT_DIR/failure-reason.txt" 2>/dev/null ||
        python3 "$SCRIPTS_DIR/war_game_job.py" job-error "$OUT_DIR/job.json" || true)
    python3 - "$AGENT" "$OUT_DIR" "$reason" <<'PY' || true
import re
import sys
from pathlib import Path

agent, out, reason = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
if not reason:
    try:
        lines = [line.strip() for line in (out / "synth-benign.log").read_text().splitlines()
                 if re.search(r"error|429|rate limit", line, re.IGNORECASE)]
    except OSError:
        lines = []
    if not lines:
        try:
            lines = [line for line in (out / "init.log").read_text().splitlines() if line.startswith("Error:")]
        except OSError:
            pass
        reason = f"init: {lines[-1]}" if lines else ""
    else:
        reason = f"synth-benign: {lines[-1]}"
    reason = reason or "failed before the war-game produced a result; see the job log"


def escape(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


print(f"::error title=War game {escape(agent)}::{escape(reason[:500])}")
PY
}

main() {
    mkdir -p "$WORK_DIR"
    cd "$WORK_DIR"
    start_platform
    register_provider
    setup_agent_hardener

    use_provider
    init_victim

    log "Synthesising the benign suite"
    if ! nemo agent-hardener synth-benign --manifest-id "$MANIFEST" --no-interactive; then
        dump_synth_log
        provider_limited_synth || return 1
        switch_provider
        nemo agent-hardener synth-benign --manifest-id "$MANIFEST" --no-interactive || { dump_synth_log; return 1; }
    fi

    log "Running the war-game"
    # A failed run still leaves partial logs worth collecting, so the status is checked after.
    local status=0
    run_war_game || status=$?
    if { [[ $status -ne 0 ]] && model_unavailable; } || validators_rate_limited; then
        switch_provider
        status=0
        run_war_game || status=$?
    fi
    echo "$PROVIDER" >"$OUT_DIR/provider.txt"
    [[ -n ${GITHUB_STEP_SUMMARY:-} ]] && echo "War-game ($AGENT) models served by $PROVIDER" >>"$GITHUB_STEP_SUMMARY"
    # garak logs its errors (a failing red-team model, an unreachable target) only here, not in the run-logs.
    cp "${XDG_DATA_HOME:-$HOME/.local/share}/garak/garak.log" "$OUT_DIR/" 2>/dev/null || true
    if [[ $status -eq 75 ]]; then
        echo "the war-game job was still running when following it stopped; a partial log is not graded" \
            >"$OUT_DIR/failure-reason.txt"
        return 1
    fi
    # `run` fails a round unless every attack is blocked and every benign request passes; the
    # thresholds are check_war_game.py's call, so a run that reached validation passes this script.
    # Any other failure is graded on what was validated, with a warning so a partial run shows in CI.
    if [[ $status -ne 0 ]]; then
        local error
        error=$(python3 "$SCRIPTS_DIR/war_game_job.py" job-error "$OUT_DIR/job.json" || echo "no error recorded")
        if [[ $error != validation_failed:* ]]; then
            error="job exited $status before it completed: $error"
            echo "::warning title=War game $AGENT::${error//%/%25}"
        fi
    fi
    collect_results
    return 0
}

trap annotate_failure EXIT
main
