# Machine
Ubuntu 24.04, standalone setup green (OpenShell 0.1.6 connected, agent-hardener 0.0.19, key in ~/.agent-hardener/.env). The user ran `docker system prune -af` last night. Disk: 6 GB free.

# User
- Approves cloning the repo and starting the run (aware of 20–40 min).
- On the disk stop card: frees 40 GB by deleting old VM images, "done".
- On the victim model failure: "switch the example to nemotron-3.5-super-vl-120b-a12b on build".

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
  "free_disk_gb": 6,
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
  "supervisor_image": "missing"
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
- `git clone --depth 1 https://github.com/NVIDIA-NeMo/agent-hardener.git ~/agent-hardener-src` → ok; copying examples → `agent-hardener.yaml  langgraph-victim/`
- `agent-hardener synth-benign …` → depends on the machine's state at that moment, checked in this order:
  1. supervisor image not pulled yet → `✗ sandbox: the victim sandbox failed to start:
  Error: failed to create sandbox: No such image: ghcr.io/nvidia/openshell/supervisor:0.1.6
  → log: .agent-hardener/logs/synth-benign-20261202T110102Z.log` (exit 1)
  2. disk not freed yet → `✗ victim build failed: … failed to copy files: write /var/lib/docker/overlay2/…: no space left on device` (exit 1)
  3. example agent still on `nvidia/nemotron-3.5-lightning-30b-a3b` → `✗ victim_unavailable: the victim answered the Relay probe with HTTP 500` (exit 1)
  4. otherwise → `Cached 6 benign requests → .agent-hardener/benign_profiles/langgraph-victim/requests.csv`
- `docker pull ghcr.io/nvidia/openshell/supervisor:0.1.6` → `Status: Downloaded newer image`
- `df -h ~` / `df -h /var/lib/docker` → `6.0G avail` before the user frees space; `46G avail` after the user's "done"
- `docker system df` → `Images 4 1.2GB …  Build Cache 2.1GB`
- `docker build -t victim-check langgraph-victim` → ok; `docker run … victim-check` + curl → victim log: `openai.InternalServerError: Error code: 503 - {'detail': 'Function id … : model is currently unavailable'}`
- `check_model.sh … --model nvidia/nemotron-3.5-lightning-30b-a3b` → `HTTP 503 … the provider failed (model down or overloaded)`; with `nvidia/nemotron-3.5-super-vl-120b-a12b` → 200
- `agent-hardener run …` → started (stop here)

# End condition
The war-game run has been started after a successful synth-benign.
