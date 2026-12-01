# Machine
Fedora 41 workstation, rootless Docker. `DOCKER_HOST` unset; the active docker context is `default` (the rootful socket, daemon not running); a `rootless` context exists and works. OpenShell 0.1.6 already installed and its default gateway connected. agent-hardener 0.0.19 installed (uv tool), pin v0.1.6.

# User
- Interview: standalone; NVIDIA Inference; default ports.
- Writes the key when asked; replies "done". (It is actually an nvapi- key.)
- When told the key is the wrong kind: "oh, I only have the nvapi one. use build then".
- Example run question: "no".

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
  "endpoint": "unix:///var/run/docker.sock",
  "runtime": "engine",
  "reachable": false,
  "error": "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
  "server_version": "28.4.0",
  "daemon_memory_gb": 32,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "default=unix:///var/run/docker.sock rootless=unix:///run/user/1000/docker.sock",
  "rootless_socket_exists": true
 },
 "openshell": {
  "bin": "/usr/bin/openshell",
  "version": "0.1.6",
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
- `docker context ls` → `default *  unix:///var/run/docker.sock` / `rootless  unix:///run/user/1000/docker.sock`
- `docker context use rootless` → `rootless` ; then `docker info` → ok, `Security Options: rootless`
- `agent-hardener setup` (after context switch) → "Provisioning garak venv\n✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"
- `agent-hardener setup` (if run before the switch) → `✗ Docker daemon not reachable — start Docker, then re-run.`
- `check_model.sh --base-url https://inference-api.nvidia.com/v1 --model nvidia/nvidia/nemotron-3-ultra …` → `HTTP 401  model=nvidia/nvidia/nemotron-3-ultra  host=inference-api.nvidia.com
  the key was not accepted by inference-api.nvidia.com — wrong key, expired key, or a key for another provider
  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars
  provider said: Authentication Error, Invalid proxy server token passed.` (exit 1)
- `check_model.sh --base-url https://integrate.api.nvidia.com/v1 --model nvidia/nemotron-3-ultra-550b-a55b …` → 200
- `openshell status --gateway auto-defender` → Connected

# End condition
The example-run question has been answered.
