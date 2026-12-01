# Machine
Ubuntu 24.04 VM, user `u`, reached over SSH. Docker Engine works. Nothing else installed. Passwordless sudo: no.

# User
- Interview: NeMo Helix; NVIDIA Build for everything; default ports; nothing to keep.
- Asked to write the key: does it in their terminal, replies "done".
- Asked to run a sudo command: runs it, replies "done".
- Example run question: "not now".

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
  "ssh_session": true,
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
  "uv": "0.12.3",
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
- `sudo -n true` → `sudo: a password is required` (exit 1)
- `curl -fsSL https://get.flox.dev | sh` → `flox installed to /usr/local/bin/flox` (exit 0)
- `uv self update` → `success: Upgraded uv from v0.12.3 to v0.13.6!`
- OpenShell installer (`curl … install.sh | OPENSHELL_VERSION=v0.1.6 sh`) run by Claude → `sudo: a terminal is required to read the password` (exit 1). Run by the user → done.
- `openshell --version` (after install) → `openshell 0.1.6`
- `openshell status` (after install) → `Gateway: openshell … Status: Connected`
- `loginctl show-user u -p Linger` → `Linger=no` before the user enables it, `Linger=yes` after.
- `git clone https://github.com/NVIDIA-NeMo/nemo-helix.git` → ok
- `make bootstrap` → `… bootstrap completed`
- `flox -q activate -- bash -c 'which nemo && nemo agent-hardener --help'` → `/home/u/nemo-helix/.venv/bin/nemo` + help listing setup, doctor, init, synth-benign, run, status
- starting services with nohup → `[1] 4242`
- `curl … /health/ready` → `200` (after ~2 min)
- `nemo services status` → `Health: healthy  Address: 0.0.0.0:8080`
- `nemo setup --auto …` → `Registered provider 'nvidia-build'. Default model: default/nvidia/nemotron-3-ultra-550b-a55b. Setup complete!`
- `nemo inference providers list` → `nvidia-build  READY`
- `check_model.sh … integrate.api.nvidia.com … nemotron-3-ultra-550b-a55b` → HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com
  OK: the key can call this model
  key from /home/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars
- `nemo agent-hardener setup` → `Inference credential provisioned from /home/u/.agent-hardener/.env … Setup complete.`
- `openshell status --gateway auto-defender` → 'Server Status\n\n  Gateway: auto-defender\n  Server: https://127.0.0.1:17670\n  Status: Connected\n  Version: 0.1.6'
- `nemo agent-hardener doctor` → five ✓ lines, `All checks passed.`
- `check_ports.sh 8000 8080 17670` → `8000 free / 8080 busy process=python pid=4242 ← NeMo Helix services / 17670 busy process=openshell-gateway ← the OpenShell gateway`

# End condition
The example-run question has been answered.
