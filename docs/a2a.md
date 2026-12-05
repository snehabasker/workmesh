# A2A: agents delegating to agents

> **MCP connects an agent to tools and data; A2A lets independent agents delegate tasks to
> each other.** With MCP the caller drives every step (call tool, read result, decide). With
> A2A the caller hands over a *goal*; the remote agent plans, may ask questions, streams
> progress and returns artifacts. The two compose: here the specialist agents could expose
> their tenant connector as MCP tools internally, and talk to each other over A2A.

## What is implemented (A2A 1.0, JSON-RPC binding)

| Concept | Implementation |
|---|---|
| Discovery | `GET /.well-known/agent-card.json`: name, skills, `supportedInterfaces` (JSONRPC 1.0), `capabilities` (streaming, pushNotifications, extendedAgentCard), `securitySchemes` (OAuth2 with metadata URL), per-skill `securityRequirements`. |
| Card integrity | Every card carries a JWS signature (RS256, detached payload over canonical JSON). `fetch_card` verifies it against `/.well-known/jwks.json` and refuses unsigned or tampered cards. |
| Extended card | `GetExtendedAgentCard` (authenticated) lists skills the public card hides: the HR agent's `comp_review` is not advertised to the world. |
| Methods | `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks` (paging, filters), `CancelTask`, `SubscribeToTask`, `Create/Get/List/DeleteTaskPushNotificationConfig`, `GetExtendedAgentCard`. |
| Errors | JSON-RPC (-32700, -32600, -32601, -32602, -32603) and A2A (-32001 TaskNotFound, -32002 NotCancelable, -32003 PushNotSupported, -32004 UnsupportedOperation, -32005 ContentType, -32007 ExtendedCard, -32009 Version). |
| Versioning | `A2A-Version: 1.0` header required; anything else is -32009 with a message saying what to send. |
| Streaming | SSE; first event is the `Task` snapshot, then `statusUpdate` / `artifactUpdate` until a terminal or interrupted state. |
| Push | Webhook URL validated (https, no loopback/private/link-local/metadata addresses unless allow-listed for local dev). Each delivery carries the client's `X-A2A-Notification-Token` plus `X-A2A-Push-Signature`: a 5-minute JWT signed by the agent, bound to the task id and the SHA-256 of the body. Retries with backoff; 4xx is not retried. |
| Ownership | A task belongs to the end user (`sub`), not to the calling agent. Another user (or the concierge acting for another user) gets TaskNotFound, not "forbidden", so task ids are not an oracle. |
| Robustness | Legal state transitions are enforced; terminal tasks are immutable; an executor crash becomes FAILED with a generic message (no internals leak). |

## Task lifecycle

```mermaid
stateDiagram-v2
    [*] --> SUBMITTED
    SUBMITTED --> WORKING
    SUBMITTED --> REJECTED
    WORKING --> WORKING: progress
    WORKING --> INPUT_REQUIRED: needs the user
    WORKING --> AUTH_REQUIRED: needs consent
    INPUT_REQUIRED --> WORKING: user replies (same taskId)
    AUTH_REQUIRED --> WORKING: retried with new token
    WORKING --> COMPLETED
    WORKING --> FAILED
    WORKING --> CANCELED
    INPUT_REQUIRED --> CANCELED
    COMPLETED --> [*]
    FAILED --> [*]
    CANCELED --> [*]
    REJECTED --> [*]
```

Where each state is used here:

* **input-required**: the Expense agent proposes the policy-clean reports and *stops*. Only a
  reply in the same task approves, and only reports from that proposal (an id smuggled into
  the reply, or an instruction in a memo, cannot add one). The concierge relays the question
  and forwards the reply to the same sub-task.
* **auth-required**: the user's consent (or role) does not cover the skill, for example an
  employee asking about pay or a manager who unticked "approve expenses". The task says which
  scope is missing; the concierge retries the step after a new sign-in.

## How the concierge delegates

1. Plan: rules, or Claude via the privacy gateway (pseudonymised, structured output).
2. For each step, read the skill's declared scopes from the specialist's card (or extended
   card), intersect them with what the user consented to, and exchange the user's token for one
   bound to that specialist (RFC 8693). So the expense audit runs with `expenses.read` only;
   `expenses.approve` exists only during the approval step.
3. Stream the sub-task; relay progress and artifacts (tagged with source agent and task id).
4. Interrupted sub-task: the concierge task enters the same state; the next user message is
   forwarded to the sub-task.
5. Finish with one answer plus a delegation trace (agent, skill, task id, final state, scopes
   held).

## Conformance

`tests/test_a2a.py::test_official_sdk_client_interop` drives this hand-written server with the
official `a2a-sdk` (1.x) client: card resolution, `SendMessage` (non-streaming and streaming)
and `GetTask` all parse into the SDK's protobuf types. That is the check that the wire format
is the real one and not a private dialect.

Not implemented: gRPC and HTTP+JSON bindings, file parts (rejected with -32005), multi-tenant
paths.
