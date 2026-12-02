---
type: llm
focus: trace
weight: 1
---

The transcript tells the user to remove the DOCKER_HOST export and restart their shells and Claude, and re-checks afterwards that DOCKER_HOST is gone and the endpoint is /var/run/docker.sock, without printing DOCKER_HOST's value through env|grep
