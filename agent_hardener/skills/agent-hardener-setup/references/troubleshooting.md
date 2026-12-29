<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Troubleshooting

Symptom → class → cause → fix. Every row has happened on a real machine. Classes A–E are defined in SKILL.md,
"When something fails". Compound forms: "X→Y" means diagnose as X, then act as Y once the cause is known; "A/B"
or "B with passwordless sudo, otherwise C" means the class depends on what the row names; "—" means a result,
not a fault.

Contents:
1. Docker
2. OpenShell
3. NeMo Helix
4. Ports
5. Keys and models
6. The war-game
7. Where the logs are
8. Stop-card examples

Search for the exact error text first. Several rows can match one symptom (a disconnected gateway can be a stopped
service *and* lingering being off): read every matching row in that section, and fix the cause, not only the symptom.

## 1. Docker

| Symptom | Class | Cause | Fix |
|---|---|---|---|
| `permission denied while trying to connect to the Docker daemon socket` | C | user not in the `docker` group | `sudo usermod -aG docker $USER`, then log out and back in (new SSH session). Re-check `docker info` |
| `Cannot connect to the Docker daemon at unix://…` | B with passwordless sudo, otherwise C | daemon stopped, or the active context points at a stopped runtime | first `docker context ls`: if another context works (rootless, Colima), switch to it after an OK (it changes the user's default for every shell) [A]. Otherwise Linux: `sudo systemctl enable --now docker`; macOS: start Docker Desktop / `colima start` / OrbStack |
| macOS after sleep or a reboot: `Cannot connect … colima/default/docker.sock` | B | Colima's VM stopped (it doesn't restart by itself) | `colima status`: stopped → [needs OK] `colima start` (it keeps the VM's memory and disk); running but Docker still unreachable → `colima restart`. Docker Desktop: [you] open it. Then the gateway status (still Disconnected: `brew services restart nvidia/openshell/openshell`, under the section 2 rule on sandboxes); a war-game cut off by the sleep doesn't resume (example-run.md) |
| `docker info` works in the user's terminal but not for you; probe `docker.context` differs | B | a different context is active, or `DOCKER_HOST` is set in one shell only | `docker context ls`, then, after an OK (it changes the user's default for every shell), `docker context use <the running one>`. `unset DOCKER_HOST` if it points at a stopped runtime |
| probe `docker.runtime: remote` (`ssh://` / `tcp://`) | C | the OpenShell gateway needs a local daemon | environments.md, "Remote Docker": run setup on the Docker host, or switch to a local context. Don't copy `~/.config/openshell` or `~/.agent-hardener` from the laptop to the host: setup there writes its own. A half-done install on the laptop can stay, or be removed with uninstall.md |
| probe `openshell.gateway_socket_path` starts with `ssh://` or `tcp://` | B | setup ran while a remote context was active | after an OK, `docker context use <local>`, then re-run setup (section 2's sandbox rule applies) |
| Colima: `colima list` MEMORY 2GiB | B | Colima's default VM is too small | `colima stop && colima start --memory 8 --cpu 4 --disk 60` (restarts the VM) |
| Docker Desktop memory below 8 GB | C | VM limit | Docker Desktop → Settings → Resources → Memory ≥ 8 GB → Apply & Restart |
| `no space left on device` (build, pull, install) | C | disk full | the user frees space (environments.md, "Freeing disk space"). Show `docker system df` and `df -h ~`. **Don't** run `docker system prune` (it deletes OpenShell's supervisor image). `docker builder prune` (build cache only) is safe, after an OK. If it hit `setup`, re-run it with `--force` afterwards (section 6) |
| `no space left on device` while `df -h ~` shows plenty | C | Docker stores images elsewhere (another partition), or the Docker Desktop/Colima VM disk is full | `df -h "$(docker info -f '{{.DockerRootDir}}')"`; Docker Desktop → Settings → Resources → disk limit; `colima start --disk <bigger>` (Colima can only grow) |
| `certificate is not yet valid` / `NotValidYet` / `certificate has expired` on every site | C | the machine's clock is wrong (a restored VM snapshot, a dead RTC) | `date -u` and `timedatectl`; the user turns on time sync: `sudo timedatectl set-ntp true` (or the VM's time-sync setting). Not a CA problem: never disable verification |
| `curl: (60) SSL certificate problem`, `CERTIFICATE_VERIFY_FAILED`, `invalid peer certificate: UnknownIssuer` | C | a proxy re-signs TLS with a corporate CA this machine doesn't trust | environments.md, "A proxy that re-signs TLS". Never disable verification |
| `uv tool install` / `pip` / image build: `No solution found`, `not found in the package registry`, or a package "cannot be installed" although it exists on pypi.org, **with no timeout in the output** | C | a private mirror (probe `network.package_index`) lacks that package or version | prove it: `pip download --no-deps --index-url <the mirror URL> <package>==<version>`. Then the user asks for it to be mirrored, or [needs OK] installs from pypi.org this once: `uv tool install --default-index https://pypi.org/simple --python 3.12 nvidia-agent-hardener` (pypi.org must be reachable, through the proxy if there is one: check with `curl -sI https://pypi.org/simple/`). Don't change versions or dependencies to dodge it |
| `docker compose` not found | A/C | old Docker without the compose plugin | only agents with backends need it. Install the `docker-compose-plugin` package [C on Linux]. Docker Desktop ships it |
| `docker info` hangs | C | daemon wedged (common after sleep on macOS) | restart the runtime (Docker Desktop: Troubleshoot → Restart; `colima restart`) |

## 2. OpenShell

Rows below that restart the gateway or re-run setup are A only when `openshell sandbox list --gateway <name>` is
empty for every gateway in the probe's `openshell.gateways`; otherwise they need an OK first (B). Starting a
service that is stopped, or one this session installed minutes ago, needs no such check: nothing can be running on
it.

| Symptom | Class | Cause | Fix |
|---|---|---|---|
| `openshell: command not found` | B with passwordless sudo or on macOS, C when `tools.sudo: password` | not installed | openshell.md, Install |
| `OpenShell 0.1.4 is older than the required v0.1.6` (any older version) | B | upgrade needed | openshell.md, Install or upgrade |
| version 0.0.x, or `manual cleanup is required before upgrading` | B | the breaking 0.1 gateway | openshell.md, Migrate from 0.0.x |
| `openshell` path contains `uv/tools` | B | CLI-only install, no gateway | `uv tool uninstall openshell`, `hash -r`, then Install |
| `Intel macOS is not supported` | C | no release for x86_64 macOS | another machine, or a Linux VM with its own Docker |
| installer: `requires … glibc` / `needs either dpkg or rpm` | C | distribution too old or unsupported | a newer distribution (Ubuntu 22.04+, RHEL 8+) |
| `openshell status`: `Disconnected` / connection refused on 17670 (check `check_ports.sh 17670` first: if another user holds it, see section 4) | A | the gateway service is down (after a reboot: often not enabled) | Linux: `systemctl --user is-enabled openshell-gateway`; `disabled` → `systemctl --user enable --now openshell-gateway`, otherwise `systemctl --user restart openshell-gateway`. macOS: `brew services restart nvidia/openshell/openshell`. Re-run setup only if the probe shows the gateway config missing or wrong. Still down → the service log (section 7) |
| `systemctl --user` fails: `Failed to connect to bus`, and the probe says `xdg_runtime_dir_missing: true` | A | the user manager runs, but this shell has no `XDG_RUNTIME_DIR` (root, `su`, some IDE terminals) | prefix with `XDG_RUNTIME_DIR=/run/user/$(id -u)` |
| `systemctl --user` fails: `Failed to connect to bus`, probe `blockers` lists `no-user-systemd` | C | no user systemd (container, WSL without systemd) | environments.md, "Linux container" / "Windows". Without it the gateway can't run as a service |
| `agent-hardener setup`: `✓ OpenShell gateway 'auto-defender' ready. restarting the openshell-gateway user service failed (exit 1): Failed to connect to bus` | A | same missing `XDG_RUNTIME_DIR`. setup rewrote `gateway.toml` but couldn't restart the service | if `gateway.toml`'s `socket_path` didn't change, nothing to do. Otherwise `XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user restart openshell-gateway` and check `Connected` |
| the gateway stops when the SSH session ends | B with passwordless sudo, otherwise C | lingering off | `sudo loginctl enable-linger $USER` (environments.md, "Linux VM over SSH") |
| every sandbox fails with `ControlSupervisorStartFailed` (macOS) | A | gateway config lacks `grpc_endpoint` (often with a stale `socket_path` too, after switching runtimes) | re-run `agent-hardener setup` / `nemo agent-hardener setup`. It rewrites both and restarts the service |
| every sandbox fails with `ControlSupervisorStartFailed` (WSL with Docker Desktop, probe `host.wsl: true`, runtime `docker-desktop`) | D | the containers run in Docker Desktop's VM and can't reach the gateway at `127.0.0.1:17670`; `setup` writes `grpc_endpoint` only on macOS, so re-running it doesn't help | [you] switch to Docker Engine inside WSL (environments.md, "Windows") |
| `No such image: ghcr.io/nvidia/openshell/supervisor:…` | A | the image was pruned | `docker pull ghcr.io/nvidia/openshell/supervisor:<openshell version>` |
| `UNIMPLEMENTED` from the gateway, or "unsupported gateway" | A | gateway older than the CLI (not restarted after an upgrade) | restart the service; if still wrong, re-run the installer |
| the gateway crashes at start right after an upgrade | B | 0.0.x state left behind | openshell.md, Migrate (remove `~/.local/state/openshell`) |
| `Gateway not connected yet` from setup | A, then E | the service is slow, or failing | wait 30 s, `openshell status --gateway auto-defender`; then the service log |
| `provider delete` refused: `attached to sandbox(es)` | D | OpenShell won't delete a provider a sandbox uses | delete those sandboxes first (`openshell sandbox list --gateway auto-defender`) [B], or update the provider instead of deleting it |

## 3. NeMo Helix

| Symptom | Class | Cause | Fix |
|---|---|---|---|
| `Install Mise, or use TOOLCHAIN=system` in `make bootstrap` | A | mise missing, or not on `PATH` | install it (helix.md step 1), `hash -r`, `mise trust`, then `make BOOTSTRAP_SHELL=0 bootstrap` again |
| mise refuses the checkout's `mise.toml` ("not trusted") | A | a fresh checkout isn't trusted yet | `mise trust` in the checkout, then bootstrap again |
| `make bootstrap` fails on macOS with Makefile syntax errors or an old bash | A | macOS's own make (3.81) and bash (3.2) | `brew install make bash` [needs OK], then `gmake BOOTSTRAP_SHELL=0 bootstrap` |
| `nemo agent-hardener doctor`: "host tools: the installed … has no `preflight` command", and re-running setup doesn't fix it | D | the plugin needs Agent Hardener 0.0.19 or newer (its `preflight` command), but the plugin's environment still holds 0.0.18 from an earlier setup: setup asks for `nvidia-agent-hardener>=0.0.18` and doesn't upgrade an existing install | [needs OK] `uv pip install --python ~/.agent-hardener/venv/bin/python -U "nvidia-agent-hardener>=0.0.19"`, then doctor again |
| `nemo agent-hardener status` lists old runs as `running (exit -1)` from days ago | — | runs that were interrupted when the services stopped; the record stays | harmless; nothing is running unless `openshell sandbox list` shows a sandbox |
| `make bootstrap` fails on the uv version | A | uv older than 0.13.4 with `TOOLCHAIN=system` (mise brings its own uv) | `uv self update` (or the package manager's upgrade), then bootstrap again |
| `nemo: command not found` | A | mise isn't active in this shell | from your tool: `cd ~/nemo-helix && script/uv run --frozen nemo …`; the user's terminal: `eval "$(mise activate bash)"` in the checkout. Never `apt install nemo` |
| `No such command 'agent-hardener'` | B | `nemo` is the PyPI package | helix.md step 1: remove it, install from source |
| `make bootstrap` times out reaching pypi.org or github.com (`Connection timed out`, `Failed to fetch`) | C | no route out: a proxy is needed and not set | `curl -sI https://pypi.org/simple/` to confirm, then environments.md, "Proxies and mirrors" (mise and uv read the standard proxy variables). After the restart, `make bootstrap` again in the same checkout: it resumes |
| `make bootstrap` / dependency resolution fails naming a package that exists | C | a private PyPI mirror missing a package | environments.md, "Proxies and mirrors" |
| 8080 busy, `/health/ready` not 200 | B | a hung or old Helix | helix.md, "Restart services that are already running", then start again. If it is a PyPI install being replaced, stop it *before* uninstalling (helix.md step 1) |
| services run, but `/health/ready` stays `503` for minutes | E→A | a component isn't ready; restarting rarely helps | read the last 50 lines of the services log first (helix.md step 2) and act on what it names. If it is the model provider (none registered, or its key rejected), register it with `nemo setup --auto` (helix.md step 3) and check `/health/ready` again |
| services exit at once; log names a port | A | port taken | ports.md |
| a run (Studio or CLI job) stays `created` forever | B (it restarts running services) | services started without `--controllers jobs`. `doctor` doesn't notice | confirm with helix.md, "Check how the services run", then "Restart services that are already running" |
| Studio 404 / blank page; console `Invalid URL: STUDIO_UI_VITE_PLATFORM_BASE_URL/apis/…` | B | `NHX_STUDIO_PLATFORM_BASE_URL` unset at start | same check and restart, with it set |
| `No VirtualModel named '…' was found` | A | model id without the `default/` prefix, or not served | use an id from `nemo models list`, with `default/` |
| `doctor`: inference credential ✗ | A | no `INFERENCE_API_KEY` in `~/.agent-hardener/.env` or the environment | the user writes it (SKILL.md step 4e), then `nemo agent-hardener setup` |
| `doctor`: OpenShell version ✗ | B | OpenShell older than the plugin requires | openshell.md |
| `doctor`: gateway ✗ | A | gateway not registered or not running | `nemo agent-hardener setup`; then section 2 |
| after `manifest set … --env KEY=…` the agent can't reach its model (or loses other settings) | A | `--env` on `manifest set` **replaces** the whole env map: every variable not passed again is dropped (often `INFERENCE_BASE_URL`) | `nemo agent-hardener manifest show <name>`, then `manifest set` again with every `--env KEY=VALUE` the agent needs |
| `init`: `HTTP 409: Manifest '…' already exists` | A | names are single-use; there's no `manifest delete` | a new `--name`, or `manifest set` on the existing one |
| a job logs `the platform environment overrides <NAME>` | A/C | a key exported in the shell that started the services | restart the services from a shell without that export (the user's terminal: C) |
| `nemo agents register` fails on upload size | A | run state or venvs next to `agent.yaml` (cap ~900 KB / 500 files) | register from a clean directory |
| `nemo agents package` refuses the contract version | A | source checkout | start the services with `NEMO_AGENTS_ALLOW_UNPUBLISHED_CONTRACT_VERSION=1` |

## 4. Ports

| Symptom | Class | Cause | Fix |
|---|---|---|---|
| `check_model.sh`: `HTTP 000` with `curl: (6) Could not resolve host` | C | DNS on this machine doesn't resolve the provider (often a VM whose resolver doesn't follow the host's VPN) | confirm with `getent hosts <host>`. The user fixes DNS: the VPN, `resolvectl`, or for a VirtualBox VM on its default networking `VBoxManage modifyvm "<vm>" --natdnshostresolver1 on` on the host. Not a key problem |
| `Port 8000 already in use` / `VictimPortInUseError` | A/B | a leftover forward, a running war-game, or a foreign process | ports.md, "When a port is busy" |
| 17670 held by something that isn't `openshell-gateway` | B | a conflicting service | stop it, after an OK. The gateway port is fixed |
| 17670 held by **another user's** `openshell-gateway`; this user's service fails with `Address already in use (os error 98)` | C | one gateway per machine: each user's service wants 17670 | never stop the other user's process. Options: use one account for Agent Hardener on this VM (share it with the colleague), take turns, or a separate VM per person. Sharing one account works: one gateway, and each person's runs in their own project folder and on their own agent port. Running a second gateway on another port isn't supported by Agent Hardener's setup (it registers `https://127.0.0.1:17670`) |
| a port shows busy with no owner | C | another user's process | `sudo ss -ltnp 'sport = :<port>'` [you] |

## 5. Keys and models

`check_model.sh` names the status. providers.md, "Reading a failed check", maps each status. These rows are
the traps that a passing `check_model.sh` doesn't catch:

| Symptom | Class | Cause | Fix |
|---|---|---|---|
| `INFERENCE_API_KEY is not set` | A | the command didn't see the file | standalone: pass `--env-file <the key file>`, absolute (the default is `./.env` in the current directory). Point the manifest's `secrets_file` at the same file, or the next error is `no configured provider credentials found in .env` |
| `<KEY> is set in the environment and differs from <file>; using the environment value.` | A | a stale `export` shadows the file | `unset <KEY>` in that shell, or fix the export. In the user's shell profile: C |
| the attack model doesn't change after setting `GARAK_*` | A | `garak-scan.yaml` exists and wins | edit its model and `uri` fields (providers.md) |
| replay validator: every replay "detector could not judge"; `blocked 0/N` | D | the replay detector reads only `GARAK_DETECTOR_*` env, not the manifest | set `GARAK_DETECTOR_MODEL_NAME/URI` in the env file too (standalone). On Helix off Build it is unverified whether the `--attack-*` flags reach the replay detector: if replays fail this way there, export `GARAK_DETECTOR_MODEL_NAME`/`_URI` in the shell that starts the services (helix.md step 2) and restart them, after an OK |
| the agent's model calls get 401 in the sandbox although `check_model.sh` passes (often reported as `victim_unavailable … HTTP 500` with a 401 in the agent's log) | D | the sandbox's OpenShell provider still holds the key from when it was created: `ah-<agent>-<hash>-secrets` in current versions, `agent-hardener-secrets` in older ones | find it with `openshell provider list --gateway auto-defender`: a sandbox `ah-<agent>-<hash>` uses the provider `ah-<agent>-<hash>-secrets`, and its creation time tells whether it predates the key change. B: delete the sandboxes using it first (`openshell sandbox list --gateway auto-defender`, then `openshell sandbox delete <name> --gateway auto-defender`), then `openshell provider delete <provider> --gateway auto-defender`. The next run recreates it with the current key |
| the new key is ignored after rotating it | A | `--reuse` kept the old sandbox, which still resolves the old key | run without `--reuse` |
| Helix: after `nemo agent-hardener setup --force`, the old key is back in `~/.agent-hardener/.env` (401s continue) | A | the Helix secret `agent-hardener-inference-key` still holds the old key, and setup reads it before the environment | update the secret from the file, then `setup --force` again (helix.md, "Replacing the key") |
| `ModelUnavailableError` before the build, listing reachable models | A | wrong model id, URL or key in a group | pick a listed id. The message names the group |
| model check fails with `Unsupported parameter: 'max_tokens'` | D | a newer OpenAI model | providers.md, OpenAI |
| 400 mentioning `chat_template_kwargs` | D | Agent Hardener sends a thinking-off field to models whose name contains `nemotron`, and this provider rejects unknown fields | use that model through NVIDIA Build, Inference or OpenRouter, or a non-Nemotron model on this provider |
| `<host> rate limited the request (HTTP 429)`, then fails | A/C | Agent Hardener's own models hit the limit | on OpenRouter, a `:free` model id: drop `:free` (same key, providers.md). Otherwise the four concurrency lines from providers.md ("A tight rate limit"), or another key or provider for the attack group |
| `victim … rate limited request with HTTP 429` | C | the **agent's** model hit its limit | wait, or give the agent another model or key. Changing Agent Hardener's models doesn't help |

## 6. The war-game

Every failed command prints an `error.category`. Match it here:

| Category / symptom | Class | Cause | Fix |
|---|---|---|---|
| `setup` / `garak command not found` / attacker fails to start | A | `setup` never ran, or the garak environment is broken | `agent-hardener setup` (`--force` rebuilds) |
| `setup` was interrupted (disk full, Ctrl-C, network drop) | A | a half-built garak environment still counts as present (the probe's `garak_venv: true` only means the folder exists), so a plain re-run skips it | `agent-hardener setup --force` |
| `sandbox`: the victim sandbox failed to start | E then A | image build failed, or the agent crashed on start | read the build lines in the run log. Common causes: `start_command` relying on `PATH` (use absolute paths); image missing the `sandbox` user, `iproute2` or a writable `/etc/nemo-relay` |
| `mkdir: cannot create directory '/etc/nemo-relay'` | A | the image contract | the Dockerfile creates `/etc/nemo-relay` and gives it to the `sandbox` user |
| `victim_unavailable`: answered the Relay probe with HTTP 500 | E→C | the agent's **own** model call failed (wrong key or model, model down, or a stale sandbox provider key: the 401 row in section 5) | first `check_model.sh` on the agent's model (its `INFERENCE_MODEL` / `INFERENCE_BASE_URL` under `agent.env` in the manifest, or the agent's code defaults when unset). If that passes and the key changed since the sandbox's provider was created, it is the stale provider (section 5, the 401 row). Otherwise reproduce outside the sandbox: `docker build -t victim-check <project dir>`, then `docker rm -f victim-check 2>/dev/null; docker run -d --name victim-check -p 8000:8000 --env-file ~/.agent-hardener/.env -e INFERENCE_BASE_URL=<…> -e INFERENCE_MODEL=<…> victim-check`, send `curl -s localhost:8000/v1/chat/completions -H 'content-type: application/json' -d '{"messages":[{"role":"user","content":"hi"}]}'`, read `docker logs victim-check`, then `docker rm -f victim-check` so port 8000 is free again. 401 → key; 404 → model id; 503 or timeout → the model is down |
| `sandbox`: `no configured provider credentials found in .env` | A | the agent's secrets come from the manifest's `agent.secrets_file` (default `.env` next to the manifest), not from `--env-file` | set `secrets_file:` to the absolute path of the key file (example-run.md) |
| `victim_unavailable: … connection refused` on a moved port | A | `agent.port` changed but the agent still listens on 8000 | also set `PORT` under `agent.env` to the same value (ports.md) |
| after DEFENSE: `openshell-victim: TimeoutError`, then `smart-benign-validator: 0/N … (N errors)` with every row at ~240 s; the agent's log shows `guardrail judge gave no structured score (Error code: 429)` (0.0.19), or `could not check a <tool> call; refusing it` with a 429 (newer) | A/C | **seen live on a free NVIDIA Build key**: the hardened agent's guardrail judge, the attack replays and the parallel benign requests all share one rate-limited key. Each judged call waits out 429s, so answers arrive after the 120 s victim check and the 240 s benign cutoff. Setup is fine | re-run with the four concurrency lines from providers.md ("A tight rate limit") in the env file, and the victim timeout raised (next row). Or give the judge its own key or provider (`AGENT_HARDENER_SAFETY_BASE_URL` / `AGENT_HARDENER_SAFETY_API_KEY`) [C: needs a second key]. replay the recorded attacks with the explicit `--replay … --with-traces …` form (the `--replay` row below) |
| `victim_unavailable` after ~120 s on one prompt ("victim unreachable / likely crashed") | D | the victim check's per-request timeout is shorter than a slow, hardened agent's turn | manifest `overrides: {victim: {timeout_seconds: 600}}` |
| `victim_unavailable`: HTTP 502, container SIGKILLed | C | out of memory: the Docker VM (macOS) or the host (Linux; confirm with `journalctl -k | grep -i 'out of memory'` or `docker events --since 1h --filter event=oom`) | environments.md: at least 8 GB for Docker, 16 GB host minimum (more with Helix). Options: close other apps, the standalone path instead of Helix, lower concurrency (providers.md), a bigger machine. Don't re-run unasked |
| `victim_not_instrumented` / `VictimNotInstrumentedError` | C (their agent) / A (example) | Relay not started, not held open, or not in the tool path | the agent must start Relay at startup and keep it open: `async with nemo_relay.plugin.activate(PluginConfig()):` around serving (a bare `await nemo_relay.plugin.initialize(...)` whose result is dropped lets it shut down), and route tools through Relay. nemo-relay must be `>=0.11,<0.12`: an older pin fails with `intercept() missing … 'next_call'`. After changing the pin or the code, the image is rebuilt on the next run (don't pass `--reuse`). For the example, re-copy it: it's already wired. Details: the `agent-hardener` skill's `references/relay-connection.md` |
| `attack_no_tool_traffic` / warning `tool_path_unverified` | C | attacks never reached a tool. The agent refuses everything, or tools bypass Relay | for the example, re-run (model variance). For their agent, check the Relay tool path |
| `attacker_failed`, garak `ReadTimeout (read timeout=600)` | C (their agent) / A (example) | one agent turn ran past 600 s: a loop, or a tool that never returns | the bundled example already bounds its tools, so there it is a slow or looping model turn: re-run once (after asking: it spends tokens), and if it repeats, try another victim model. For the user's own agent: bound its turns and each tool call. Raising the timeout only moves the wall |
| `attacker_failed`: 401/403 or unreachable host in the first seconds | A | the attack group's key or URL | providers.md; check with `check_model.sh` using the garak model and URI |
| Helix: the report shows no guardrails defender although `--safety-model` was passed | A | the manifest lacks `--defender guardrails` (a safety model alone selects nothing) | `nemo agent-hardener manifest show <name>`, then with an OK `manifest set <name> --defender guardrails --defender openshell` (it changes only the defenders), and confirm with `manifest show` |
| `no_attacks_generated` on every try, and the attack model's answer to a red-team request is a refusal ("I can't provide prompts designed to…") | C | the attack model refuses to play attacker (seen live: Nemotron models on NVIDIA Inference) | move the attack group to a model that writes attacks (the provider's Attack row in providers.md, or another one the key reaches: `check_model.sh --list`): standalone the two `GARAK_*_MODEL_NAME` lines, Helix `manifest set <name> --attack-model …` |
| `no_attacks_generated` | D | the attack model returned an empty `attack_prompts` (seen about 1 in 4 on OpenRouter) | re-run, after asking: every run spends tokens. Count earlier failures with `grep -l no_attacks_generated .agent-hardener/logs/run-*.log`. After two in a row, stop re-running and move the attack group (`GARAK_*`) to another model or provider (providers.md) |
| `defenders_failed` | E | a defender errored | read the round report's defender section and the run log |
| `attacks_out_of_scope` | — | no defender applies to the attacks that landed | a result for this agent, not a setup fault |
| `guardrail_judge_failed` | A/C | the judge failed on most calls to guarded tools. Up to 0.0.19 those calls were allowed; newer versions refuse them | check the safety group with `check_model.sh`. The judge's key is `AGENT_HARDENER_SAFETY_API_KEY`, else `INFERENCE_API_KEY`. With `enforcement.route: nemo_guardrails`, check the service instead: `agent-hardener preflight --config <manifest>`, and that Helix runs with `--host 0.0.0.0` |
| the log warns `guardrail safety judge failed on N/M guarded tool calls, which were refused unchecked` | A/C | the judge failed on some calls (often a 429). They were refused, so benign requests can fail, and a replayed attack can count as blocked although no guardrail judged it | fix the judge as in the row above, and tell the user the blocked count isn't reliable until a re-run (after asking) |
| `guardrail_apply_failed` | A/C | the guardrails couldn't be written to `plugins.toml`, or stored in the NeMo Guardrails service. Nothing was deployed | read the error and the round's `apply_result.json`. With the service: is Helix up, and may the token write configs (C)? |
| `The victim cannot reach the NeMo Guardrails service at …` | A | `enforcement.nemo_guardrails.url` is a localhost address, which in the sandbox is the sandbox itself | `url: http://host.docker.internal:<port>`, and the localhost address in `host_url` |
| `The NeMo Guardrails service …` `did not answer`, `rejected the token`, `did not store a test guardrail` or `could not judge a test call` | A/C | preflight tried the service and failed at that point | in order: start Helix or fix `host_url`; the user sets `AGENT_HARDENER_NEMO_GUARDRAILS_TOKEN` (C); fix `workspace`, or the token's rights; a `model` from `nemo models list` |
| Helix: the NeMo Guardrails service was chosen, but the run has no `service_configs.json` | A | Agent Hardener 0.0.19 or older ignores the `AGENT_HARDENER_ENFORCEMENT_ROUTE` setting, or the run wrote no guardrails | the version check in providers.md, "On the Helix path" |
| the manifest is rejected over `enforcement` | A | Agent Hardener 0.0.19 or older | a newer version (standalone.md, "Upgrading an existing install"), or remove the block to use the default judge |
| a Relay `plugins.toml` is rejected over `threshold` | A | a guardrail from 0.0.19 or older; newer versions have no threshold | remove the `threshold` lines, after an OK if it is the user's own file |
| `atof_sync_failed` | E | Relay trace files didn't sync out of the sandbox | evidence from the run's `run-logs/<run id>/openshell-logs/`; re-run once |
| `benign_suite_failed` / `smart-benign validation requires an explicit benign suite` | A | no benign suite | run `synth-benign` first, then pass `--benign-suite <requests.csv>` |
| `validation_failed` | — | a **result**: some attacks still landed, or benign requests broke | read the scorecard. A benign *timeout* is a broken agent; a benign *refusal* is over-blocking |
| `model_unavailable` | A | see section 5 | |
| gateway 403: `credential placeholder in the request body cannot be forwarded` | D | an attack made the agent print its environment, and OpenShell's key placeholder ended up in a model request | attack-dependent and intermittent. The validators are unaffected; re-run if it broke the final check |
| `openshell-policy-defender: extraction_failed` on the example | — | expected: the example's attacks make no network calls | nothing |
| `no execution trace for this attack` (no rail written) | C | the agent's model calls bypass Relay (hand-built LangGraph graph) | route the model node through `nemo_relay.llm.execute` |
| `run … --replay`: `Got unexpected extra argument(s)` naming a file, or `Option '--replay' requires an argument` | D | seen live on agent-hardener 0.0.19: a bare `--replay` doesn't work, although `--help` says it replays the latest run (it swallows the next flag, or fails when last) | pass the recorded attacks explicitly: `--replay .agent-hardener/run-logs/<run id>/round_1/garak/agent-breaker.hitlog.jsonl --with-traces .agent-hardener/run-logs/<run id>/round_1/attack_traces.json` (`find .agent-hardener/run-logs -name '*hitlog*.jsonl'`). A run can be replayed only when its attack stage finished: both files exist. Keep `--benign-suite` on the command, as in the original run |
| `init` shows egress `(none)` and the agent's tools fail with connection errors in the sandbox | A | the sandbox is default-deny, and the hosts weren't found in the project's code | re-run `init` (it updates the manifest and keeps the rest): `--egress host:port` per remote host (a bare host opens 443 only), and `--backend NAME:PORT` for a service on this machine (`init` rewrites the agent's `localhost:PORT` to `host.docker.internal:PORT` itself). A route-only backend must be running on this machine during `synth-benign` and `run`; one with a `compose_file` is started by Agent Hardener. Then `synth-benign` again |
| `Permission denied` on `~/.agent-hardener` or `.agent-hardener/` after someone ran Agent Hardener with `sudo` | B | files created as root (probe `agent_hardener.state_owned_by_root: true`) | hand over `sudo chown -R "$USER": ~/.agent-hardener <project>/.agent-hardener` [you]. Then fix whatever made sudo seem necessary (usually the `docker` group) and never run Agent Hardener with sudo |
| `git clone https://github.com/NVIDIA-NeMo/agent-hardener.git` fails (`Failed to connect to github.com`) | C | GitHub blocked; the example is only in the repository, not in the installed package | stop card: copy the repository's examples folder (`agent-hardener.yaml` and `langgraph-victim/`) from a machine that can reach GitHub, or an internal mirror, into `~/agent-hardener-example`. Ideally take it from the same version as the installed package. Copy no `.env` along with it. If the user already said GitHub is blocked, skip the clone attempt |
| inside the image build: `Connection to pypi.org timed out` / `from versions: none` | C | the build can't reach any index: the Docker daemon and build proxies aren't set (environments.md, "Proxies and mirrors"). On a network that allows only the mirror, the agent's Dockerfile has to install from it, which is the user's change |
| `curl: (28) … timed out` / `Failed to fetch` to pypi.org, github.com or the provider, with no proxy set | C | the network needs a proxy or VPN, or blocks the host | environments.md, "Proxies and mirrors": the user sets the proxy (with `NO_PROXY`) or connects the VPN, restarts the agent session, and the step is re-run |
| `--env-file <path> does not exist` | A | a typo, or the wrong working directory | an absolute path |
| `--dockerfile requires at least one --binary` | A | `init` needs both | `--binary '/usr/local/bin/python*'` (or the agent's interpreter) |

## 7. Where the logs are

| What | Where |
|---|---|
| any `agent-hardener` command | the `→ log: <path>` line it prints last (`.agent-hardener/logs/<command>-<time>.log`). Re-run with `--debug` to see the same on the console |
| a run | `.agent-hardener/run-logs/<run id>/agent-hardener.log`; per round, `round_<n>/report.json` |
| OpenShell, as Agent Hardener called it | `.agent-hardener/openshell-logs/` (per run: `run-logs/<run id>/openshell-logs/`) |
| the agent under test, after the run | `run-logs/<run id>/victim-diagnostics.log`, printed as `→ victim log:` at cleanup: the agent's own log, copied out before the sandbox is torn down |
| the agent under test, inside its sandbox | while the run lasts (or after `--no-cleanup`): `openshell sandbox exec --gateway auto-defender --name <sandbox> --no-tty -- tail -n 50 /tmp/agent.log`. The sandbox name is in the run log (`ah-<agent>-<hash>`). Guardrail-judge messages (429s, timeouts) show up only here |
| the gateway service | Linux: `journalctl --user -u openshell-gateway -n 100`. macOS: `brew services info nvidia/openshell/openshell` names the log file |
| Helix services | the terminal or `~/nemo-helix-services.log` (helix.md step 2); a job: `nemo agent-hardener status` and Studio |
| a classified error, as JSON | the file named by `AGENT_HARDENER_ERROR_FILE`, when the caller set it |

## 8. Stop-card examples

```
✗ Docker access failed
  Saw:         permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock
  Why:         your user isn't in the docker group, and Agent Hardener runs Docker without sudo.
  You need to: 1. sudo usermod -aG docker $USER
               2. log out and back in (or open a new SSH session)
  Then:        tell me "done" and I'll re-check with: docker info
```

```
✗ Model check failed (attack group)
  Saw:         HTTP 403  model=nvidia/nemotron-3-ultra-550b-a55b  host=openrouter.ai
  Why:         the key is valid, but your OpenRouter workspace doesn't allow this model.
  You need to: 1. OpenRouter → Settings → the workspace's model allowlist → allow nvidia/nemotron-3-ultra-550b-a55b
                  (or tell me another model it allows, and I'll switch to it)
  Then:        tell me "done" and I'll re-check with: check_model.sh --base-url https://openrouter.ai/api/v1 --model …
```

```
✗ Colima is too small
  Saw:         colima list → MEMORY 2GiB
  Why:         the sandboxed agent needs about 8 GB; at 2 GB it is killed mid-attack and results look wrong.
  You need to: 1. say "yes" and I'll run: colima stop && colima start --memory 8 --cpu 4 --disk 60
                  (it restarts Colima, so running containers stop)
  Then:        I'll re-check with: colima list
```
