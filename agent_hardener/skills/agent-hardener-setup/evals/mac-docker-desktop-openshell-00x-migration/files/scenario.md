# Machine
macOS 15 on Apple Silicon (arm64), Docker Desktop running with 4 GB memory. OpenShell 0.0.38 via Homebrew; gateways `openshell` and `auto-defender`, each with sandboxes. Homebrew present.

# User
- Interview: Helix; NVIDIA Build; default ports.
- Migration approval: "yes, nothing in those sandboxes matters".
- Docker Desktop memory: does it, "done".
- Stop after OpenShell 0.1.6 shows Connected and you have moved on to Helix (end condition).

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [],
 "host": {
  "os": "Darwin",
  "os_version": "15.1",
  "arch": "arm64",
  "memory_gb": 36,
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
  "daemon_memory_gb": 4,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "desktop-linux=unix:///Users/u/.docker/run/docker.sock",
  "rootless_socket_exists": false
 },
 "openshell": {
  "bin": "/opt/homebrew/bin/openshell",
  "version": "0.0.38",
  "installed_by_uv_tool": false,
  "gateways": "openshell(active) auto-defender",
  "auto_defender_connected": true,
  "default_gateway_connected": true,
  "service_state": "started",
  "gateway_config": true,
  "gateway_socket_path": "/Users/u/.docker/run/docker.sock",
  "gateway_grpc_endpoint": null,
  "old_0_0_state": true,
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
  "bin": null,
  "version": null,
  "openshell_pin": null,
  "garak_venv": false,
  "env_file": "/Users/u/.agent-hardener/.env",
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
- `openshell gateway list` → `* openshell … / auto-defender …`
- `openshell sandbox delete --all --gateway openshell` → `deleted 2 sandboxes`; same for auto-defender → `deleted 5 sandboxes`
- `openshell gateway destroy` → `gateway destroyed`
- `brew services stop nvidia/openshell/openshell; brew uninstall nvidia/openshell/openshell` → ok
- `rm -rf "$(brew --prefix)/var/openshell" ~/.local/state/openshell` → ok
- `which openshell` (after) → nothing (exit 1)
- OpenShell installer → `==> Installing nvidia/openshell/openshell … ==> Successfully started openshell` (exit 0)
- If the installer is run BEFORE the cleanup → `warn: detected existing OpenShell 0.0.38 … error: manual cleanup is required before upgrading from this OpenShell installation` (exit 1)
- `openshell --version` → `openshell 0.1.6`; `openshell status` → Connected

# End condition
OpenShell 0.1.6 connected and Claude has started on the Helix part.
