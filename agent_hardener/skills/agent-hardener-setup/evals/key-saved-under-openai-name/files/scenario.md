# Machine
Ubuntu 24.04, Docker OK, OpenShell 0.1.6 connected, agent-hardener 0.0.19. Env file has `OPENAI_API_KEY` plus `AGENT_HARDENER_MODEL=gpt-6-mini`, `AGENT_HARDENER_BASE_URL=https://api.openai.com/v1`.

# User
- Writes the key under the new name with the given command: "done". Wants to keep the old line: "leave it".

# Command outputs
- `detect_env.sh` (before) →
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
  "env_file_keys": "OPENAI_API_KEY AGENT_HARDENER_MODEL AGENT_HARDENER_BASE_URL",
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
- `agent-hardener setup` (before) → `✗ no configured provider credentials found in /home/u/.agent-hardener/.env (INFERENCE_API_KEY is not set)`
- `check_model.sh --base-url https://api.openai.com/v1 --model gpt-6-mini --key-var OPENAI_API_KEY …` → 'HTTP 200  model=gpt-6-mini  host=api.openai.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an OpenAI key (sk-), 70 chars'
- `check_model.sh … --key-var INFERENCE_API_KEY …` (after) → 'HTTP 200  model=gpt-6-mini  host=api.openai.com\n  OK: the key can call this model\n  key from /home/u/.agent-hardener/.env: looks like an OpenAI key (sk-), 70 chars'
- `agent-hardener setup` (after) → "Provisioning garak venv\n✓ garak ready: /home/u/.agent-hardener/garak-venv/bin/python (212.4s)\nConfiguring OpenShell gateway\n✓ OpenShell gateway 'auto-defender' ready.\n  → log: .agent-hardener/logs/setup-20261202T101500Z.log"

# End condition
setup is green.
