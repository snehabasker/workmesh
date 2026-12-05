# 0005: The LLM is optional and sits behind a privacy gateway

**Status:** accepted

**Context.** Routing free text and summarising findings benefit from a model; correctness,
authorization and approvals must not depend on one, and personal data must not reach it.

**Decision.** All model calls go through `PrivacyGateway`: purpose-bound minimisation,
pseudonymisation, a record of everything sent, structured outputs, refusal fallback enabled.
Deterministic planners do the same jobs offline; any LLM failure falls back to them and the
output says so (`planner: "rules (LLM unavailable)"`).

**Consequences.** The demo and all tests run without credentials; LLM quality is measured
separately from system correctness.
