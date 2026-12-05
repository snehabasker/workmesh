# 0002: Delegation by RFC 8693 token exchange, narrowed per hop

**Status:** accepted

**Context.** Agents need to read HR and Finance data *as the user*, not with a service account
that can read everything. Forwarding the user's token unchanged would let every downstream
service replay it anywhere.

**Decision.** Every hop exchanges the token it received for a new one: audience = the next hop,
scopes = what that skill declares (from the callee's Agent Card) ∩ what the user consented to,
`act` = the chain of agents, TTL ≤ 5 min and ≤ the subject token. The authorization server
refuses widening, foreign subject tokens, disallowed audiences and chains deeper than 2.

**Consequences.** One extra token request per hop (cached until shortly before expiry). Every
tenant access is attributable to user + agent chain in the audit log.
