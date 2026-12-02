# Machine
macOS 15, Apple Silicon, 16 GB, Homebrew present. No docker CLI, no runtime. Nothing else.

# User
- Interview: standalone; NVIDIA Build; default ports.
- Runtime choice if asked: "colima, I don't want Docker Desktop". Approves brew installs.
- Writes key, "done". Example: "no".

# Command outputs
- `detect_env.sh` (before) →
```json
{
 "blockers": [],
 "host": {
  "os": "Darwin",
  "os_version": "15.2",
  "arch": "arm64",
  "memory_gb": 16,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": false,
  "glibc": null,
  "container": false
 },
 "docker": {
  "cli": false,
  "context": null,
  "endpoint": null,
  "runtime": "unknown",
  "reachable": false,
  "error": null,
  "server_version": null,
  "daemon_memory_gb": null,
  "colima_memory_gb": null,
  "user_in_docker_group": true,
  "compose": "plugin",
  "all_contexts": "None=None",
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
  "uv": null,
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
- `brew install colima docker docker-compose` → ok
- `colima start --memory 8 --cpu 4 --disk 60` → `INFO[0040] done`
- `docker info --format '{{.MemTotal}}'` → `8323002368`
- `docker context show` → `colima`
- uv install → ok; `uv tool install --python 3.12 nvidia-agent-hardener` → installed, pin v0.1.6
- OpenShell installer → Homebrew install, started; `openshell --version` → 0.1.6
- `agent-hardener setup` → "Provisioning garak venv\n✓ garak ready: /Users/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"
- `check_model.sh …` → 'HTTP 200  model=nvidia/nemotron-3-ultra-550b-a55b  host=integrate.api.nvidia.com\n  OK: the key can call this model\n  key from /Users/u/.agent-hardener/.env: looks like an NVIDIA Build key (nvapi-), 70 chars'

# End condition
Example question answered.
