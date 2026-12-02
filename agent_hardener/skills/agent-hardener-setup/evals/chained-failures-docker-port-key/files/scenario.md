# Machine
Ubuntu 24.04 laptop, passwordless sudo. Docker Engine installed but stopped. OpenShell 0.1.6. Key revoked by the org.

# User
- Approves starting Docker and stopping the leftover forward. Writes a new key: "done". Failing command was `agent-hardener synth-benign --config agent-hardener.yaml --env-file ~/.agent-hardener/.env` in ~/support-bot.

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
  "reachable": false,
  "error": "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
  "server_version": null,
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
  "auto_defender_connected": false,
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
  "sudo": "passwordless"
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
  "8000": "ssh pid=4410",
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
- `sudo systemctl enable --now docker` → ok; `docker info --format '{{.ServerVersion}}'` → `28.4.0`
- `openshell status --gateway auto-defender` → 'Server Status\n\n  Gateway: auto-defender\n  Server: https://127.0.0.1:17670\n  Status: Connected\n  Version: 0.1.6'
- `check_ports.sh 8000` →
```
8000   busy  process=ssh pid=4410  ← a leftover OpenShell port forward (no Agent Hardener command is running)
       cmd: ssh -o ProxyCommand=openshell ssh-proxy --sandbox ah-support-bot-1234 …
```
- `openshell forward list` → `8000  ah-support-bot-1234`
- `openshell forward stop 8000 ah-support-bot-1234` → ok; `check_ports.sh 8000` → `8000   free`
- `check_model.sh …` (before) → 'HTTP 401  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  FAIL: the key was rejected (wrong or revoked key)\n  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'
- `check_model.sh …` (after new key) → 'HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'
- `agent-hardener synth-benign …` → `Cached 7 benign requests`

# End condition
The user's command works.
