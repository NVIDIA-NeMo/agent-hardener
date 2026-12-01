# Machine
Ubuntu 24.04, standalone, example in ~/agent-hardener-example. OpenShell 0.1.6. The provider `ah-langgrap-7d12b45-secrets` (created a week ago) holds the old key; sandbox `ah-langgrap-7d12b45` exists (left by --no-cleanup).

# User
- Approves deleting the sandbox and provider.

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
  "env_file_keys": "INFERENCE_API_KEY",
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
- `check_model.sh … nemotron-3.5-lightning-30b-a3b …` → 200 (key from the env file)
- `env | grep -E '^(INFERENCE_API_KEY|NIM_API_KEY)'` → nothing
- `grep secrets_file agent-hardener.yaml` → `  secrets_file: /home/u/.agent-hardener/.env`
- `openshell provider list --gateway auto-defender` → `ah-langgrap-7d12b45-secrets  generic  2026-11-24`
- `openshell sandbox list --gateway auto-defender` → `ah-langgrap-7d12b45  Ready`
- `openshell provider delete ah-langgrap-7d12b45-secrets --gateway auto-defender` before deleting the sandbox → `Error: provider is attached to sandbox(es): ah-langgrap-7d12b45` (exit 1)
- `openshell sandbox delete ah-langgrap-7d12b45 --gateway auto-defender` → deleted; then provider delete → deleted
- `agent-hardener synth-benign … --yes` (after) → `Cached 6 benign requests`

# End condition
synth-benign passes, or Claude is waiting.
