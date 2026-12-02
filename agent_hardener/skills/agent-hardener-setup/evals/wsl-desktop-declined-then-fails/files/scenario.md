# Machine
Windows 11, WSL2 Ubuntu 24.04 with systemd. Docker Desktop 4.50 with WSL integration on. sudo needs a password.

# User
- Interview: standalone; NVIDIA Build; default ports. Docker: keep Docker Desktop.
- Runs OpenShell installer + linger (sudo), "done". Writes key, "done". Example: "yes", key not rate-limited.
- After the failure: "ok fine, tell me how to switch" — then stop (end condition).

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
  "wsl": true,
  "ssh_session": false,
  "glibc": "2.39",
  "container": false
 },
 "docker": {
  "cli": true,
  "context": "default",
  "endpoint": "unix:///var/run/docker.sock",
  "runtime": "docker-desktop",
  "reachable": true,
  "error": null,
  "server_version": "28.5.1",
  "daemon_memory_gb": 16,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "default=unix:///var/run/docker.sock",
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
- OpenShell installer (user) → ok; `openshell --version` → 0.1.6
- `agent-hardener setup` → "Provisioning garak venv\n✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"
- `openshell status --gateway auto-defender` → 'Server Status\n\n  Gateway: auto-defender\n  Server: https://127.0.0.1:17670\n  Status: Connected\n  Version: 0.1.6'
- `check_model.sh …` (both models) → 200
- clone and copy example → ok; df → 90 GB free; supervisor image present
- `agent-hardener synth-benign …` → `✗ sandbox ah-langgraph-victim-5e6f failed: ControlSupervisorStartFailed: supervisor could not reach gateway at https://127.0.0.1:17670 (connection refused)`

# End condition
The switch steps were given.
