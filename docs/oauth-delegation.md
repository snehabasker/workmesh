# Delegated access: agents acting on behalf of a person

The question that matters with HR and Finance data is not "is this agent allowed?" but **"is
this agent, acting for this person, for this purpose, allowed?"** Service accounts with broad
read access answer the wrong question. Here every request carries the person's identity, the
chain of agents acting for them, and only the scopes that hop needs.

## Flow

```mermaid
sequenceDiagram
    participant U as Employee (testdrive-app)
    participant AS as Authorization server
    participant C as Concierge
    participant E as Expense agent
    participant T as HCM tenant
    U->>AS: authorize (code + PKCE S256, resource=concierge-agent, scopes)
    AS-->>U: consent page (user can untick; role caps what can be granted)
    U->>AS: code + code_verifier
    AS-->>U: access token {sub: E10173, aud: concierge-agent, scope: ...}
    U->>C: A2A SendMessage (Bearer user token)
    C->>AS: token exchange (subject_token=user token, audience=expense-agent, scope=expenses.read)
    AS-->>C: {sub: E10173, aud: expense-agent, act: {sub: concierge-agent}}
    C->>E: A2A SendStreamingMessage (Bearer exchanged token)
    E->>AS: token exchange (audience=tenant, scope=expenses.read)
    AS-->>E: {sub: E10173, aud: tenant, act: {sub: expense-agent, act: {sub: concierge-agent}}}
    E->>T: RaaS Expense_Lines (Bearer tenant token)
    T-->>E: only rows E10173 may see
```

## Rules the authorization server enforces

| Rule | Why |
|---|---|
| PKCE S256 required; `plain` refused; exact redirect URI match | code interception |
| Code is single-use; a replay revokes the refresh family it issued | stolen codes |
| Consent = requested ∩ ticked ∩ entitled-by-role | an employee cannot consent to `hr.comp.read` |
| Refresh tokens rotate; reusing an old one revokes the whole family | stolen refresh tokens |
| Exchange: subject token's `aud` must be the requesting client | an agent cannot exchange a token it merely saw |
| Exchange: audience must be allow-listed for that client | the concierge cannot go straight to the tenant |
| Exchange: requested ⊆ held, else `invalid_scope` (not silently trimmed) | no escalation |
| Exchange: result ⊆ client's ceiling for that audience | the HR agent never holds expense scopes |
| Exchanged tokens: 5 min, and never outlive the subject token | revocation reaches the chain |
| Delegation depth ≤ 2 (`act` nesting) | no unbounded agent chains |
| Verifiers: RS256 only, `typ: at+jwt` (RFC 9068), issuer, own audience | alg confusion; push JWTs or ID tokens used as access tokens |

Also: RFC 8414 metadata, JWKS (kid = RFC 7638 thumbprint; resource servers refetch on an
unknown kid, so keys can rotate), revocation (RFC 7009), introspection (RFC 7662), and client
credentials for the one machine client (`payroll-sync`, directory scope only).

## Authorization in the tenant (the resource server decides)

Scopes say *what kind* of data; the tenant still decides *whose*:

* rows: directory for everyone; leave and pay only for yourself, people under you (any
  depth), or as an HR partner; expense reports you submitted, approve, or whose submitter
  you manage, or all of them as Finance; approvals only by the named approver.
* fields: `personal` and `sensitive` groups (birth date, home address, national ID, bank
  account) are never released to a delegated token, even when the person could see them
  directly. No agent task needs them, so no agent gets them.
* hidden rows are 404, not 403: no existence oracle.
* every access is audited with `principal` and the full `act` chain.

## What a production deployment would change

* The demo IdP picks a persona; production federates to the company IdP (OIDC) and keeps
  everything after sign-in as is.
* `private_key_jwt` or mTLS client authentication instead of client secrets; sender-constrained
  tokens (DPoP or mTLS-bound) so a leaked agent token is useless elsewhere.
* Revocation checks across processes through introspection (in-process the mesh shares the
  revocation list directly).
* Rich Authorization Requests (RFC 9396) for per-transaction consent, such as "approve these
  three reports".
