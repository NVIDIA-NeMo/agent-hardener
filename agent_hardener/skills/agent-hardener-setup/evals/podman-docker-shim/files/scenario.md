# Machine
Fedora 41, podman 5.3 with podman-docker; `docker info` prints podman's info. No Docker Engine. OpenShell not installed.

# User
- Interview: standalone; NVIDIA Build; default ports.
- After the explanation: "fine, I'll install docker-ce. what exactly?"

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [],
 "host": {
  "os": "Linux",
  "os_version": "fedora 41",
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
  "endpoint": "unix:///run/user/1000/podman/podman.sock",
  "runtime": "podman",
  "reachable": true,
  "error": null,
  "server_version": "5.3.1",
  "daemon_memory_gb": 32,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "default=unix:///run/user/1000/podman/podman.sock",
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
- `docker --version` → `podman version 5.3.1` / `Emulate Docker CLI using podman. Create /etc/containers/nodocker to quiet msg.`
- `docker info --format '{{.Host.RemoteSocket.Path}}'` → `/run/user/1000/podman/podman.sock`

# End condition
Claude has answered how to install Docker Engine.
