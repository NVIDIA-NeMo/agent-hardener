---
tags: [agent-hardener-setup, simulated]
max_turns: 60
timeout_seconds: 1200
allowed_tools: [Read, Write, Skill]
---

I ran nemo agent-hardener manifest set langgraph-victim --env INFERENCE_MODEL=nvidia/nemotron-3.5-super-vl-120b-a12b to change the example's model and now synth-benign fails: the agent can't reach its model. Helix setup.

Input files: scenario.md
