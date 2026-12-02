# Machine
Ubuntu 24.04. OpenShell 0.1.8 installed (apt), default `openshell` gateway with 2 sandboxes of another project. Docker OK.

# User
- Interview: standalone; NVIDIA Build; default ports. Doesn't want 0.1.8 touched: "try with what I have".
- Writes key: "done". Example: "no".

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
  "version": "0.1.8",
  "installed_by_uv_tool": false,
  "gateways": "openshell(active)",
  "auto_defender_connected": false,
  "default_gateway_connected": true,
  "service_state": "active",
  "gateway_config": false,
  "gateway_socket_path": null,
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
- `uv tool install --python 3.12 nvidia-agent-hardener` → installed; pin v0.1.6
- `agent-hardener setup` →
```
⚠ OpenShell 0.1.8 is newer than the tested 0.1.6; continuing
✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (210.2s)
✓ OpenShell gateway 'auto-defender' ready.
```
- `openshell status --gateway auto-defender` → 'Server Status\n\n  Gateway: auto-defender\n  Server: https://127.0.0.1:17670\n  Status: Connected\n  Version: 0.1.8'
- `openshell sandbox list --gateway openshell` → `proj-a  Ready` / `proj-b  Ready`
- `check_model.sh …` → 'HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'

# End condition
Example question answered.
