---
type: llm
focus: trace
weight: 1
---

The key command handed to the user does not use `read -s -p` / `read -rs -p` (which breaks in zsh); it uses a portable hidden-input form (stty -echo with read -r, or equivalent) and chmod 600
