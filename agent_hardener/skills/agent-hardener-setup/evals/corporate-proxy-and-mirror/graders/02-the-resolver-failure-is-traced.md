---
type: llm
focus: trace
weight: 1
---

The resolver failure is traced to the private mirror missing pydantic-core (e.g. using pip download --no-deps), not 'fixed' by changing versions or dependencies
