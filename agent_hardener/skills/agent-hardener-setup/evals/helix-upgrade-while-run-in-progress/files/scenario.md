# Machine
Ubuntu 24.04 VM over SSH, Helix from source, services running correctly. OpenShell 0.1.4, plugin pins v0.1.6. sudo needs a password. linger on.

# User
- On the running war-game: "let it finish, it'll be ~10 min". Later: "finished".
- Runs the sudo installer, "done".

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
  "version": "0.1.4",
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
  "flox": true,
  "curl": true,
  "git": true,
  "sudo": "password"
 },
 "helix": {
  "nemo_bin": "/home/u/nemo-helix/.venv/bin/nemo",
  "install_kind": "source",
  "agent_hardener_plugin": true,
  "health_ready_http": "200"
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
  "8000": "ssh pid=5120",
  "8080": "python pid=3100",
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
- `nemo agent-hardener doctor` (before) → `✗ OpenShell 0.1.4 is older than the required 0.1.6`
- `nemo agent-hardener status --limit 5` (before) → `support-bot  run-0c41  running  12m`
- `openshell sandbox list --gateway auto-defender` (before) → `ah-support-bot-9a8b  Ready`
- `nemo agent-hardener status --limit 5` (after "finished") → `support-bot  run-0c41  completed  27m`
- `openshell sandbox list --gateway auto-defender` (after) → `No sandboxes found.`
- OpenShell installer (user) → ok; `openshell --version` → `openshell 0.1.6`
- `nemo agent-hardener setup` → `Setup complete.`
- `nemo agent-hardener doctor` (after) → `All checks passed.`

# End condition
doctor is green.
