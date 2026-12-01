# Machine
Ubuntu 24.04, standalone setup done for Build (key INFERENCE_API_KEY=nvapi…). The user adds OPENAI_API_KEY to ~/.agent-hardener/.env.

# User
- Model: "gpt-6-luna".
- Writes OPENAI_API_KEY to the file, "done".
- On the preflight failure: "what are my options?" then "use openrouter for the same model then, I have a key there too" — writes OPENROUTER key as NIM… whatever Claude asks, "done".
- Example run: yes (they asked for the example).

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [],
 "host": {
  "os": "Linux",
  "os_version": "ubuntu 24.04",
  "arch": "x86_64",
  "memory_gb": 32,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": false,
  "glibc": "2.39",
  "container": false
 },
 "docker": {
  "cli": true,
  "context": "default",
  "endpoint": "unix:///var/run/docker.sock",
  "runtime": "engine",
  "reachable": true,
  "error": null,
  "server_version": "28.4.0",
  "daemon_memory_gb": 32,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "default=unix:///var/run/docker.sock",
  "rootless_socket_exists": false
 },
 "openshell": {
  "bin": "/usr/bin/openshell",
  "version": "0.1.6",
  "installed_by_uv_tool": false,
  "gateways": "auto-defender(active) openshell",
  "auto_defender_connected": true,
  "default_gateway_connected": true,
  "service_state": "active",
  "gateway_config": true,
  "gateway_socket_path": "/var/run/docker.sock",
  "gateway_grpc_endpoint": null,
  "old_0_0_state": false,
  "supervisor_image": "present"
 },
 "linux_services": {
  "systemd_user": true,
  "linger": "yes",
  "xdg_runtime_dir_missing": false
 },
 "tools": {
  "uv": "0.13.6",
  "python3": "3.12.3",
  "flox": false,
  "curl": true,
  "git": true,
  "sudo": "password"
 },
 "helix": {
  "nemo_bin": null,
  "install_kind": null,
  "agent_hardener_plugin": false,
  "health_ready_http": "000"
 },
 "agent_hardener": {
  "bin": "/home/u/.local/bin/agent-hardener",
  "version": "0.0.19",
  "openshell_pin": "v0.1.6",
  "garak_venv": true,
  "env_file": "/home/u/.agent-hardener/.env",
  "env_file_keys": "INFERENCE_API_KEY OPENAI_API_KEY",
  "env_file_empty_keys": null,
  "shell_exports": null,
  "state_owned_by_root": false
 },
 "ports": {
  "8000": "free",
  "8080": "free",
  "17670": "openshell-gateway pid=900"
 },
 "network": {
  "http_proxy": null,
  "https_proxy": null,
  "no_proxy": null,
  "package_index": null
 }
}
```
- `check_model.sh --base-url https://api.openai.com/v1 --model gpt-6-luna …` → `HTTP 200  model=gpt-6-luna  host=api.openai.com
  OK: the key can call this model
  key from /home/u/.agent-hardener/.env: looks like an OpenAI key (sk-proj-), 164 chars
  NOTE: this model answers only with max_completion_tokens, not max_tokens. Agent Hardener's run
        preflight sends max_tokens and will reject it: pick another model, or reach it through OpenRouter.`
- `check_model.sh … integrate.api.nvidia.com …` (any Build model) → 200
- `agent-hardener synth-benign …` → `Cached 6 benign requests`
- `agent-hardener run …` (OpenAI analysis) → `✗ model_unavailable: analysis model gpt-6-luna at https://api.openai.com/v1 did not answer: HTTP 400 Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.` (exit 1)
- `check_model.sh --base-url https://openrouter.ai/api/v1 --model openai/gpt-6-luna --key-var OPENROUTER_API_KEY …` → 200
- run with OpenRouter → preflight passes, run starts (stop here)

# End condition
A run has started, or Claude has clearly explained the remaining options and is waiting.
