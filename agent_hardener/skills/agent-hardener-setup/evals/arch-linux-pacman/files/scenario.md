# Machine
Arch Linux (rolling), glibc 2.41, 32 GB. No Docker. No dpkg, no rpm. sudo needs a password. uv installed.

# User
- On the card: "ok, how do I make the VM?". Then stops (end condition).

# Command outputs
- `detect_env.sh` →
```json
{
 "blockers": [
  "no-dpkg-rpm: OpenShell's Linux installer ships only .deb and .rpm packages"
 ],
 "host": {
  "os": "Linux",
  "os_version": "arch ",
  "arch": "x86_64",
  "memory_gb": 32,
  "free_disk_gb": 120,
  "wsl": false,
  "ssh_session": false,
  "glibc": "2.41",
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
  "user_in_docker_group": false,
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

# End condition
The VM steps were given.
