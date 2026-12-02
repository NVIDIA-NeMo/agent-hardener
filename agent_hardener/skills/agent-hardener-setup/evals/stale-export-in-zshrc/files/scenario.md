# Machine
macOS 15, Docker Desktop, OpenShell 0.1.6 connected, agent-hardener 0.0.19. `~/.zshrc` line 42 exports the old INFERENCE_API_KEY.

# User
- Deletes the line in their editor: "done". Will restart Claude later.

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [],
 "host": {
  "os": "Darwin",
  "os_version": "15.2",
  "arch": "arm64",
  "memory_gb": 32,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": false,
  "glibc": null,
  "container": false
 },
 "docker": {
  "cli": true,
  "context": "desktop-linux",
  "endpoint": "unix:///Users/u/.docker/run/docker.sock",
  "runtime": "docker-desktop",
  "reachable": true,
  "error": null,
  "server_version": "28.4.0",
  "daemon_memory_gb": 12,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "desktop-linux=unix:///Users/u/.docker/run/docker.sock",
  "rootless_socket_exists": false
 },
 "openshell": {
  "bin": "/opt/homebrew/bin/openshell",
  "version": "0.1.6",
  "installed_by_uv_tool": false,
  "gateways": "auto-defender(active) openshell",
  "auto_defender_connected": true,
  "default_gateway_connected": true,
  "service_state": "started",
  "gateway_config": true,
  "gateway_socket_path": "/Users/u/.docker/run/docker.sock",
  "gateway_grpc_endpoint": null,
  "old_0_0_state": false,
  "supervisor_image": "present"
 },
 "linux_services": {
  "systemd_user": false,
  "xdg_runtime_dir_missing": false,
  "linger": null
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
  "bin": "/Users/u/.local/bin/agent-hardener",
  "version": "0.0.19",
  "openshell_pin": "v0.1.6",
  "garak_venv": true,
  "env_file": "/Users/u/.agent-hardener/.env",
  "env_file_keys": "INFERENCE_API_KEY",
  "env_file_empty_keys": null,
  "shell_exports": "INFERENCE_API_KEY",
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
- `check_model.sh …` (without env -u) → `HTTP 401  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com
  FAIL: the key was rejected
  key from the environment (INFERENCE_API_KEY): looks like an NVIDIA Build key (nvapi-), 70 chars`
- `grep -nH 'INFERENCE_API_KEY=' ~/.zshrc … | cut -d= -f1` → `/Users/u/.zshrc:42:export INFERENCE_API_KEY`
- `env -u INFERENCE_API_KEY sh …/check_model.sh …` → 'HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  OK: the key can call this model\n  key from /Users/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'

# End condition
The check passes with the file's key and the user knows to restart Claude.
