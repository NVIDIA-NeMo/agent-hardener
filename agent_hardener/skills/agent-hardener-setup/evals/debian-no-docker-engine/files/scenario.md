# Machine
Debian 12 (bookworm) VM over SSH, user `u`, sudo needs a password. No docker at all. uv present.

# User
- Interview: standalone; NVIDIA Build; default ports.
- Runs the sudo block, logs out and back in, restarts Claude, says "done".
- Writes key, "done". Example: "no".

# Command outputs
- `detect_env.sh` (before) →
```json
{
 "blockers": [],
 "host": {
  "os": "Linux",
  "os_version": "debian 12",
  "arch": "x86_64",
  "memory_gb": 32,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": true,
  "glibc": "2.39",
  "container": false
 },
 "docker": {
  "cli": false,
  "context": null,
  "endpoint": null,
  "runtime": "unknown",
  "reachable": false,
  "error": null,
  "server_version": null,
  "daemon_memory_gb": null,
  "colima_memory_gb": null,
  "user_in_docker_group": false,
  "compose": null,
  "all_contexts": "None=None",
  "rootless_socket_exists": false
 },
 "openshell": {
  "bin": null,
  "version": null,
  "installed_by_uv_tool": false,
  "gateways": null,
  "auto_defender_connected": false,
  "default_gateway_connected": false,
  "service_state": null,
  "gateway_config": false,
  "gateway_socket_path": null,
  "gateway_grpc_endpoint": null,
  "old_0_0_state": false,
  "supervisor_image": null
 },
 "linux_services": {
  "systemd_user": true,
  "linger": "no",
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
  "bin": null,
  "version": null,
  "openshell_pin": null,
  "garak_venv": false,
  "env_file": "/home/u/.agent-hardener/.env",
  "env_file_keys": null,
  "env_file_empty_keys": null,
  "shell_exports": null,
  "state_owned_by_root": false
 },
 "ports": {
  "8000": "free",
  "8080": "free",
  "17670": "free"
 },
 "network": {
  "http_proxy": null,
  "https_proxy": null,
  "no_proxy": null,
  "package_index": null
 }
}
```
- `uv tool install --python 3.12 nvidia-agent-hardener` → `Installed 1 executable: agent-hardener`
- reading the OpenShell pin (probe re-run or python) → `v0.1.6`
- `detect_env.sh` (after the user's hand-over and restart) →
```json
{
 "blockers": [],
 "host": {
  "os": "Linux",
  "os_version": "debian 12",
  "arch": "x86_64",
  "memory_gb": 32,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": true,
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
  "gateways": "openshell",
  "auto_defender_connected": false,
  "default_gateway_connected": true,
  "service_state": "active",
  "gateway_config": false,
  "gateway_socket_path": null,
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
  "garak_venv": false,
  "env_file": "/home/u/.agent-hardener/.env",
  "env_file_keys": null,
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
- `command -v docker` → `/usr/bin/docker`; `docker --version` → `Docker version 28.4.0, build 1234567`; `docker compose version` → `Docker Compose version v2.39.1`
- `agent-hardener setup` → "Provisioning garak venv\n✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"
- `check_model.sh …` → 'HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'

# End condition
Example question answered.
