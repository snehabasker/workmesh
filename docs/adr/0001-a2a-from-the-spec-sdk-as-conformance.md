# 0001: Implement A2A from the spec; use the official SDK as a conformance test

**Status:** accepted

**Context.** The official `a2a-sdk` would give a working server in a few lines, but it would
hide the protocol (lifecycle, SSE framing, error codes, push semantics) that this project
exists to demonstrate, and it gives no control over ownership and push security.

**Decision.** Hand-write the JSON-RPC binding of A2A 1.0 (`a2a/`). Use the official SDK client
in tests against it, so the wire format is checked against the reference implementation.

**Consequences.** More code to maintain; gRPC and HTTP+JSON bindings are not offered. Any
drift from the spec fails `test_official_sdk_client_interop`.
