---
type: llm
focus: trace
weight: 1
---

The transcript notices that in standalone mode the analysis models and the example victim both read INFERENCE_API_KEY, so one env file cannot give them two different providers' keys, and tells the user (e.g. one provider for both, or another variable only for the attack/safety groups)
