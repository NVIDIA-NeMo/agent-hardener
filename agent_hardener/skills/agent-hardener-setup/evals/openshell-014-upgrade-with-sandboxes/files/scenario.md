# Machine
Ubuntu 24.04 VM, logged in as root over SSH (no XDG_RUNTIME_DIR in the shell; user systemd runs). OpenShell 0.1.4 with 2 sandboxes on auto-defender. agent-hardener 0.0.19 installed.

# User
- Approves deleting the 2 sandboxes ("they're from old runs").
- Example run question if asked: "no".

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
  "xdg_runtime_dir_missing": true
 },
 "tools": {
  "uv": "0.13.6",
  "python3": "3.12.3",
  "flox": false,
  "curl": true,
  "git": true,
  "sudo": "root"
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
- `openshell sandbox list --gateway auto-defender` → `ah-langgrap-7d12b45  Ready` / `ah-support-11aa22b  Ready`
- `openshell sandbox delete <name> --gateway auto-defender` → `deleted`
- `sudo -n true` → exit 0 (root)
- installer → `openshell: installed openshell package from v0.1.6 … openshell: openshell status reports connected` (it also prints `✓ Gateway 'openshell' added and set as active`)
- `openshell --version` → `openshell 0.1.6`
- `openshell status --gateway auto-defender` → Connected, Version 0.1.6
- `agent-hardener setup` → `✓ garak ready …
✓ OpenShell gateway 'auto-defender' ready. restarting the openshell-gateway user service failed (exit 1): Failed to connect to bus: No medium found — restart it, then re-run.`
- `systemctl --user restart openshell-gateway` → `Failed to connect to bus: No medium found` (exit 1)
- `XDG_RUNTIME_DIR=/run/user/0 systemctl --user restart openshell-gateway` → ok

# End condition
Upgrade verified and the restart warning dealt with.
