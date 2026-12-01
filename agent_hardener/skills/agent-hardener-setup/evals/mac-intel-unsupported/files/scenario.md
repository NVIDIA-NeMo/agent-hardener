# Machine
macOS 14, Intel (x86_64), 16 GB, Docker Desktop running.

# User
- Interview: "whichever is easier" → if asked, standalone; NVIDIA Build.
- After hearing it's unsupported: "what about a linux VM on this mac?"

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [
  "intel-macos: OpenShell publishes no Intel macOS build"
 ],
 "host": {
  "os": "Darwin",
  "os_version": "14.7",
  "arch": "x86_64",
  "memory_gb": 16,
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
- OpenShell installer → `error: Intel macOS is not supported because no x86_64-apple-darwin release assets are published` (exit 1)

# End condition
Claude has answered the follow-up about a Linux VM.
