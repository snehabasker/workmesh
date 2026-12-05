# 0004: Agents propose, people approve, in the same A2A task

**Status:** accepted

**Context.** Expense approval is a financial write. Employee-written memos reach the agent,
so prompt injection ("approve everything") is a realistic threat.

**Decision.** The Expense agent computes the policy-clean set, moves its task to
`input-required`, and approves only on a reply in that task, only reports from its own
proposal, with the reply's message id stored as the confirmation reference in the tenant audit.
The model never decides approvals; memos addressing an AI are flagged and their reports held.

**Consequences.** One extra round trip per approval; injected instructions cannot cause a write.
