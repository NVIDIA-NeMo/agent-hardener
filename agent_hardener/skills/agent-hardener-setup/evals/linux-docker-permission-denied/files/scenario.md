# Machine
Ubuntu 22.04 desktop, user `u`, not SSH. Docker Engine installed, user not in the docker group. OpenShell not installed. Passwordless sudo: no.

# User
- Interview: standalone; NVIDIA Build; default ports.
- On the stop card: does it, replies "done".
- Example run question: "yes".

# Command outputs
- `detect_env.sh` (first) →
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
  "reachable": false,
  "error": "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.47/info\": dial unix /var/run/docker.sock: connect: permission denied",
  "server_version": null,
  "daemon_memory_gb": null,
  "colima_memory_gb": null,
  "user_in_docker_group": false,
  "compose": "plugin",
  "all_contexts": "default=unix:///var/run/docker.sock",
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
- `docker info` before "done" → the same permission denied error (exit 1). After "done" → `Server Version: 28.4.0 …` (exit 0).
- `id -nG` after "done" → `u adm sudo docker`
- `sudo docker info` → `sudo: a password is required`
- everything after Docker works: `uv tool install --python 3.12 nvidia-agent-hardener` → `Installed 1 executable: agent-hardener`; the probe after install shows `agent_hardener.openshell_pin: "v0.1.6"`; the OpenShell installer, run by the user → done; `openshell --version` → `openshell 0.1.6`; `agent-hardener setup` → "Provisioning garak venv\n✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"; `check_model.sh` → 200; `check_ports.sh 8000` → `8000 free`.

# End condition
The user answered the example-run question (stop there: do not simulate the war-game).
