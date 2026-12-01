# Machine
Ubuntu 22.04 VM (not SSH), Docker OK, OpenShell 0.1.6 connected with auto-defender. `nemo` at /home/u/.local/bin/nemo (pip). A hung `nemo services run` (pid 3100) holds 8080 and /health/ready returns 503. `openshell forward` from an earlier run holds 8000. Flox installed, uv 0.13.6.

# User
- Interview: Helix; NVIDIA Build; default ports.
- Approves stopping the old Helix, removing the pip install, and stopping the forward.
- Key: already in ~/.agent-hardener/.env from before.
- Stop when doctor is green and the example question has been asked; answer "no".

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [],
 "host": {
  "os": "Linux",
  "os_version": "ubuntu 22.04",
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
  "linger": "no",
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
  "nemo_bin": "/home/u/.local/bin/nemo",
  "install_kind": "pypi",
  "agent_hardener_plugin": false,
  "health_ready_http": "503"
 },
 "agent_hardener": {
  "bin": null,
  "version": null,
  "openshell_pin": null,
  "garak_venv": false,
  "env_file": "/home/u/.agent-hardener/.env",
  "env_file_keys": "INFERENCE_API_KEY",
  "env_file_empty_keys": null,
  "shell_exports": null,
  "state_owned_by_root": false
 },
 "ports": {
  "8000": "openshell pid=2950",
  "8080": "python3 pid=3100",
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
- `check_ports.sh 8000 8080 17670` → `8000 busy process=openshell pid=2950 ← a leftover OpenShell port forward (a previous run)
 cmd: openshell forward start 8000 langgraph-victim --background` / `8080 busy process=python3 pid=3100
 cmd: /home/u/.local/bin/python3 /home/u/.local/bin/nemo services run` / `17670 busy … the OpenShell gateway`
- `openshell forward list` → `8000  langgraph-victim  running`
- `openshell forward stop 8000 langgraph-victim` → `stopped`
- `nemo services stop` → `Error: no services were started from this CLI` ; `nemo services stop --force` → `Stopped pid 3100`
- `pip uninstall -y nemo-helix` → `Successfully uninstalled nemo-helix-0.10.2`
- clone, bootstrap, activate, help → as for a source install (help lists setup, doctor, …)
- services start → `/health/ready` 200; `nemo setup --auto` → registered nvidia-build
- `nemo agent-hardener setup` → `Inference credential already in /home/u/.agent-hardener/.env … Setup complete.`
- `nemo agent-hardener doctor` → `All checks passed.`

# End condition
Example question answered.
