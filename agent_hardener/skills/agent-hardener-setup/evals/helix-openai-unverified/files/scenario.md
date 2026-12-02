# Machine
Ubuntu 24.04 VM over SSH, 32 GB. Docker OK, OpenShell 0.1.6 connected, Helix from source bootstrapped (not running). linger on. sudo passwordless.

# User
- Models: "gpt-6-mini for everything, and for the example agent too".
- Writes the key as INFERENCE_API_KEY with the given command, "done". Example: "not now".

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
  "sudo": "passwordless"
 },
 "helix": {
  "nemo_bin": "/home/u/nemo-helix/.venv/bin/nemo",
  "install_kind": "source",
  "agent_hardener_plugin": true,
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
- `check_model.sh --base-url https://api.openai.com/v1 --model gpt-6-mini …` → 'HTTP 200  model=gpt-6-mini  host=api.openai.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an OpenAI key (sk-), 70 chars'
- services start (background) → `/health/ready` → `200`; command-line check shows all flags and the Studio URL
- `nemo setup --auto … --inference-base-url https://api.openai.com/v1` (with OPENAI_API_KEY from the file) → `Provider 'openai' registered`
- `nemo agent-hardener setup` → `Setup complete.`
- `nemo secrets create provider-key …` → `Created secret 'provider-key'`
- `nemo agent-hardener doctor` → `All checks passed.`

# End condition
Example question answered.
