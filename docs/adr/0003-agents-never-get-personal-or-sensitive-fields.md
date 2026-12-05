# 0003: Delegated tokens never receive personal or sensitive field groups

**Status:** accepted

**Context.** No current agent skill needs birth dates, home addresses, national IDs or bank
accounts. Scope design alone would let a future skill ask for them.

**Decision.** The tenant drops the `personal` and `sensitive` field groups for any token with an
`act` claim, regardless of scopes. Self-service (no agent in the chain) is unaffected.

**Consequences.** A future agent use case that needs these fields requires changing this
decision explicitly (new ADR), not just adding a scope.
