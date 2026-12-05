"""A2A (Agent2Agent) protocol 1.0 - wire format helpers, written from the spec.

MCP connects an agent to tools and data; A2A lets independent agents delegate whole tasks to
each other. The units:

* Agent Card - JSON at `/.well-known/agent-card.json`: who the agent is, its skills, where to
  call it (`supportedInterfaces`), how to authenticate (`securitySchemes`), what it supports
  (`capabilities`: streaming, push notifications, extended card). Ours are signed (JWS).
* Task - unit of work with a lifecycle:
    SUBMITTED -> WORKING -> COMPLETED | FAILED | CANCELED | REJECTED       (terminal)
                         -> INPUT_REQUIRED | AUTH_REQUIRED -> WORKING ...  (interrupted)
* Message - one turn (`ROLE_USER` / `ROLE_AGENT`) made of Parts; Artifact - an output, also Parts.
  A Part is exactly one of `text`, `data` (JSON), `url` or `raw` (base64 bytes).
* Transport - JSON-RPC 2.0 over HTTP (`SendMessage`, `GetTask`, ...); streaming via
  Server-Sent Events (`SendStreamingMessage`, `SubscribeToTask`); push notifications to a
  client webhook for long tasks.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import jwt

PROTOCOL_VERSION = "1.0"
VERSION_HEADER = "A2A-Version"
CARD_PATH = "/.well-known/agent-card.json"
JWKS_PATH = "/.well-known/jwks.json"
RPC_PATH = "/a2a"

SUBMITTED, WORKING = "TASK_STATE_SUBMITTED", "TASK_STATE_WORKING"
COMPLETED, FAILED = "TASK_STATE_COMPLETED", "TASK_STATE_FAILED"
CANCELED, REJECTED = "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"
INPUT_REQUIRED, AUTH_REQUIRED = "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED"
TERMINAL = frozenset({COMPLETED, FAILED, CANCELED, REJECTED})
INTERRUPTED = frozenset({INPUT_REQUIRED, AUTH_REQUIRED})
ALL_STATES = TERMINAL | INTERRUPTED | {SUBMITTED, WORKING}

# Legal transitions; anything else is a bug in the executor and is refused.
TRANSITIONS: dict[str, frozenset[str]] = {
    SUBMITTED: frozenset({WORKING, REJECTED, CANCELED, FAILED, AUTH_REQUIRED}),
    WORKING: frozenset({WORKING, INPUT_REQUIRED, AUTH_REQUIRED, COMPLETED, FAILED, CANCELED}),
    INPUT_REQUIRED: frozenset({WORKING, CANCELED, FAILED}),
    AUTH_REQUIRED: frozenset({WORKING, CANCELED, FAILED}),
}

ROLE_USER, ROLE_AGENT = "ROLE_USER", "ROLE_AGENT"
PART_KINDS = ("text", "data", "url", "raw")


class A2AError(Exception):
    code = -32603

    def __init__(self, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.message, self.data = message, data

    def to_dict(self) -> dict:
        err = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


class ParseError(A2AError):
    code = -32700


class InvalidRequest(A2AError):
    code = -32600


class MethodNotFound(A2AError):
    code = -32601


class InvalidParams(A2AError):
    code = -32602


class InternalError(A2AError):
    code = -32603


class TaskNotFound(A2AError):
    code = -32001


class TaskNotCancelable(A2AError):
    code = -32002


class PushNotificationNotSupported(A2AError):
    code = -32003


class UnsupportedOperation(A2AError):
    code = -32004


class ContentTypeNotSupported(A2AError):
    code = -32005


class ExtendedCardNotConfigured(A2AError):
    code = -32007


class VersionNotSupported(A2AError):
    code = -32009


ERRORS_BY_CODE = {c.code: c for c in (ParseError, InvalidRequest, MethodNotFound, InvalidParams,
                                      InternalError, TaskNotFound, TaskNotCancelable,
                                      PushNotificationNotSupported, UnsupportedOperation,
                                      ContentTypeNotSupported, ExtendedCardNotConfigured,
                                      VersionNotSupported)}


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_id() -> str:
    return str(uuid.uuid4())


def text_part(text: str) -> dict:
    return {"text": text}


def data_part(data: dict) -> dict:
    return {"data": data, "mediaType": "application/json"}


def agent_message(*parts: dict, task_id: str | None = None, context_id: str | None = None,
                  metadata: dict | None = None) -> dict:
    msg: dict[str, Any] = {"messageId": new_id(), "role": ROLE_AGENT, "parts": list(parts)}
    if task_id:
        msg["taskId"] = task_id
    if context_id:
        msg["contextId"] = context_id
    if metadata:
        msg["metadata"] = metadata
    return msg


def user_message(*parts: dict, task_id: str | None = None, context_id: str | None = None,
                 metadata: dict | None = None) -> dict:
    msg = agent_message(*parts, task_id=task_id, context_id=context_id, metadata=metadata)
    msg["role"] = ROLE_USER
    return msg


def validate_message(msg: Any) -> dict:
    if not isinstance(msg, dict):
        raise InvalidParams("message must be an object")
    if not isinstance(msg.get("messageId"), str) or not msg["messageId"]:
        raise InvalidParams("message.messageId is required")
    if msg.get("role") != ROLE_USER:
        raise InvalidParams("message.role must be ROLE_USER")
    parts = msg.get("parts")
    if not isinstance(parts, list) or not parts:
        raise InvalidParams("message.parts must be a non-empty list")
    for p in parts:
        kinds = [k for k in PART_KINDS if isinstance(p, dict) and k in p]
        if len(kinds) != 1:
            raise InvalidParams("each part must have exactly one of text, data, url, raw")
        if kinds[0] in ("url", "raw"):
            raise ContentTypeNotSupported("file parts are not accepted by this agent")
    return msg


def message_text(msg: dict) -> str:
    return "\n".join(p["text"] for p in msg.get("parts", []) if "text" in p).strip()


def message_data(msg: dict) -> dict:
    out: dict = {}
    for p in msg.get("parts", []):
        if isinstance(p.get("data"), dict):
            out.update(p["data"])
    return out


# --- Agent Card signatures (detached JWS over canonical JSON) -----------------------------------

def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def canonical(card: dict) -> bytes:
    body = {k: v for k, v in card.items() if k != "signatures"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign_card(card: dict, keypair) -> dict:
    """Adds `signatures: [{protected, signature}]` - a JWS with detached payload (RFC 7515
    appendix F) over the card's canonical JSON, verifiable with the agent's JWKS."""
    token = jwt.encode({"card": _b64(canonical(card))}, keypair.private_key, algorithm="RS256",
                       headers={"kid": keypair.kid, "typ": "a2a-card+jws"})
    header, _payload, signature = token.split(".")
    return {**card, "signatures": [{"protected": header, "signature": signature,
                                    "header": {"payloadEncoding": "card-claim"}}]}


def verify_card(card: dict, public_key) -> bool:
    for sig in card.get("signatures", []):
        payload = _b64(json.dumps({"card": _b64(canonical(card))},
                                  separators=(",", ":")).encode())
        try:
            jwt.decode(f"{sig['protected']}.{payload}.{sig['signature']}", public_key,
                       algorithms=["RS256"])
            return True
        except jwt.PyJWTError:
            continue
    return False
