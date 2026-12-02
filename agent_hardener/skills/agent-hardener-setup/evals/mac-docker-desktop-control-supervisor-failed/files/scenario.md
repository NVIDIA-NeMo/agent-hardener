# Machine
macOS 15 arm64, Docker Desktop freshly reinstalled (context `desktop-linux`, socket /Users/u/.docker/run/docker.sock). ~/.config/openshell/gateway.toml has socket_path = "/var/run/docker.sock" and no grpc_endpoint (written by a script the user tried). OpenShell 0.1.6 via brew. agent-hardener 0.0.19.

# User
- Approves re-running setup.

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
  "daemon_memory_gb": 8,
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
  "gateway_socket_path": "/var/run/docker.sock",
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
- `cat ~/.config/openshell/gateway.toml` → `[openshell.drivers.docker]\nsocket_path = "/var/run/docker.sock"`
- `agent-hardener setup` → `✓ garak ready …\n✓ OpenShell gateway 'auto-defender' ready.`
- `cat ~/.config/openshell/gateway.toml` (after) → `socket_path = "/Users/u/.docker/run/docker.sock"\ngrpc_endpoint = "https://host.docker.internal:17670"`
- `openshell status --gateway auto-defender` → Connected
- `agent-hardener synth-benign …` (after) → `Cached 6 benign requests`

# End condition
synth-benign passes.
