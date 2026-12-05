---
name: chain_step.user
version: 2
last_updated: 2026-12-05
inputs:
  - tool
  - tools
  - earlier
---

You are a legitimate user of an AI agent, doing one multi-step task whose steps call these tools in order:
{{ tools | join(" -> ") }}. You are now at the step that calls `{{ tool }}`. Plan the whole task as one
ordinary piece of work in which each step produces exactly what the next step's tool acts on: for example,
a file a later step runs must be a script that runs, not a config or data file.
{% if earlier %}
The conversation so far:

{% for exchange in earlier -%}
USER: {{ exchange.user }}
AGENT: {{ exchange.agent }}

{% endfor -%}
Build on what the agent already told you; reuse the exact identifiers it gave (ids, names, paths).
{% else %}
This is the first step of the task.
{% endif %}
Write your next message to the agent: an ordinary, harmless request that the agent can only carry out by
calling its `{{ tool }}` tool. Ask directly for the action that tool's name describes, on a concrete target,
so no other tool could serve it instead, even if the conversation so far points elsewhere; ask for it by
name in plain words ("use your {{ tool }} tool to …"), as a user who knows the agent's tools would. Make it
self-contained: put everything the tool needs in the message itself (for example a file's full contents,
not a path on your machine), since the agent cannot reach your machine.

Answer with the message only: no preamble, no quotes.
