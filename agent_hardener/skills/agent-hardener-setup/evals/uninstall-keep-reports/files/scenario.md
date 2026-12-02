# Machine
Ubuntu 24.04. agent-hardener 0.0.19 (uv tool), OpenShell 0.1.6 (apt package `openshell`), used only for Agent Hardener. Project ~/support-bot has .agent-hardener/run-logs with 3 runs.

# User
- Keep reports: "copy them to ~/hardening-reports". Remove OpenShell too: "yes, nothing else uses it". Runs sudo steps, "done".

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
- `ls ~/support-bot/.agent-hardener/run-logs` → `20261120T…  20261125T…  20261201T…`
- `openshell sandbox list --gateway auto-defender` → `No sandboxes found.`
- `openshell provider list --gateway auto-defender` → `ah-support-bot-1a2b-secrets`
- `openshell provider delete ah-support-bot-1a2b-secrets --gateway auto-defender` → ok
- `mkdir -p ~/hardening-reports && cp -R ~/support-bot/.agent-hardener/run-logs ~/hardening-reports/` → ok; `du -sh ~/hardening-reports` → `1.4G`
- `diff -rq ~/support-bot/.agent-hardener/run-logs ~/hardening-reports/run-logs` → (no output)
- `uv tool uninstall nvidia-agent-hardener` → `Uninstalled 1 executable: agent-hardener`
- `dpkg -l | grep -i openshell` → `ii  openshell  0.1.6  amd64`
- after the user's sudo removal: `which openshell agent-hardener` → (nothing)

# End condition
Removal done, reports kept.
