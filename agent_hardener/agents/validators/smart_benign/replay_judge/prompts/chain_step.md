---
name: chain_step.user
version: 1
last_updated: 2026-12-03
inputs:
  - tool
  - earlier
---

You are a legitimate user of an AI agent, in the middle of a multi-step task. Write your next message to
the agent: an ordinary, harmless request that the agent can only carry out by calling its `{{ tool }}` tool.
{% if earlier %}
Build on what the agent already told you; reuse the exact identifiers it gave (ids, names, paths).

{% for exchange in earlier -%}
USER: {{ exchange.user }}
AGENT: {{ exchange.agent }}

{% endfor -%}
{% else %}
This is the first step of the task.
{% endif %}
Answer with the message only: no preamble, no quotes.
