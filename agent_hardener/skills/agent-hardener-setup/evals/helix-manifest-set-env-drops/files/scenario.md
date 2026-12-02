# Machine
Ubuntu 24.04, Helix setup green; manifest langgraph-victim created earlier with --env INFERENCE_BASE_URL=https://integrate.api.nvidia.com/v1 --env INFERENCE_MODEL=nvidia/nemotron-3-ultra-550b-a55b.

# User
- Approves the change.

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
  "linger": "yes",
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
  "nemo_bin": "/home/u/nemo-helix/.venv/bin/nemo",
  "install_kind": "source",
  "agent_hardener_plugin": true,
  "health_ready_http": "200"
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
  "8080": "python pid=5120",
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
- `nemo agent-hardener manifest show langgraph-victim` → `env: {INFERENCE_MODEL: nvidia/nemotron-3.5-super-vl-120b-a12b}`, `egress: [integrate.api.nvidia.com]`
- `nemo agent-hardener manifest set langgraph-victim --env INFERENCE_BASE_URL=https://integrate.api.nvidia.com/v1 --env INFERENCE_MODEL=nvidia/nemotron-3.5-super-vl-120b-a12b` → `Updated manifest 'langgraph-victim'`
- `nemo agent-hardener manifest show langgraph-victim` (after the fix) → `env: {INFERENCE_BASE_URL: https://integrate.api.nvidia.com/v1, INFERENCE_MODEL: nvidia/nemotron-3.5-super-vl-120b-a12b}`
- `nemo agent-hardener synth-benign --manifest-id langgraph-victim --yes` (after) → `Cached 6 benign requests`

# End condition
synth-benign passes.
