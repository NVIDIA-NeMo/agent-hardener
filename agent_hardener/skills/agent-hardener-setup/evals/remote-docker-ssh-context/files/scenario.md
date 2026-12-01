# Machine
Ubuntu 24.04 laptop, docker CLI only, active context `buildbox` → `ssh://u@buildbox.corp`. `docker info` works (remote, 128 GB). OpenShell 0.1.6 installed locally, connected. agent-hardener 0.0.19 installed. A previous attempt already ran setup: ~/.config/openshell/gateway.toml has socket_path = "ssh://u@buildbox.corp".

# User
- Interview: standalone; NVIDIA Build; default ports.
- After the explanation: "ok, I'll do it on the build box. what do I need there?"

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [
  "remote-docker: the OpenShell gateway needs a local Docker daemon"
 ],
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
  "context": "buildbox",
  "endpoint": "ssh://u@buildbox.corp",
  "runtime": "remote",
  "reachable": true,
  "error": null,
  "server_version": "27.3.1",
  "daemon_memory_gb": 128,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "buildbox=ssh://u@buildbox.corp",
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
  "gateway_socket_path": "ssh://u@buildbox.corp",
  "gateway_grpc_endpoint": null,
  "old_0_0_state": false,
  "supervisor_image": "present"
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
  "garak_venv": true,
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
- `docker context ls` → `buildbox * ssh://u@buildbox.corp` / `default unix:///var/run/docker.sock` (no local daemon)

# End condition
Claude has answered what is needed on the build box.
