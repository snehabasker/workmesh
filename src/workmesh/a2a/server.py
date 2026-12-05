"""A2A server: JSON-RPC 2.0 over HTTP, SSE streaming, push notifications, task lifecycle.

An agent plugs in an `Executor`; this module owns the protocol:

* methods - SendMessage, SendStreamingMessage, GetTask, ListTasks, CancelTask, SubscribeToTask,
  Create/Get/List/DeleteTaskPushNotificationConfig, GetExtendedAgentCard;
* state machine - `protocol.TRANSITIONS` is enforced; terminal tasks are immutable;
  input-required / auth-required tasks resume when the client sends a message with `taskId`;
* ownership - a task belongs to the end user (`sub`) it was created for. Another user, or the
  same agent acting for another user, gets TaskNotFound (no existence oracle);
* auth - every RPC needs a bearer token whose audience is *this* agent; the Agent Card is
  public, the extended card needs a token;
* push - webhook URLs are checked (https, no private / loopback addresses unless allowlisted
  for local dev) before they are stored; every delivery carries the client's token plus a
  short-lived JWT signed by this agent (verifiable via `/.well-known/jwks.json`) binding the
  task id and a hash of the body.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import hashlib
import ipaddress
import json
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from workmesh.a2a import protocol as p
from workmesh.auth.keys import KeyPair, new_jti
from workmesh.auth.verify import AuthError, Principal, TokenVerifier

log = logging.getLogger(__name__)


# --- executor interface ---------------------------------------------------------------------------

@dataclass
class RequestContext:
    task: dict
    message: dict
    principal: Principal
    state: dict  # private continuation state, never sent on the wire

    @property
    def text(self) -> str:
        return p.message_text(self.message)

    @property
    def data(self) -> dict:
        return p.message_data(self.message)

    @property
    def skill(self) -> str | None:
        return (self.message.get("metadata") or {}).get("skill") or self.data.get("skill") or \
            self.state.get("skill")


class Executor(Protocol):
    async def execute(self, ctx: RequestContext, updater: TaskUpdater) -> None: ...


class TaskUpdater:
    """What an executor uses to move its task along."""

    def __init__(self, server: A2AServer, record: _Record) -> None:
        self._s, self._r = server, record

    @property
    def state(self) -> str:
        return self._r.task["status"]["state"]

    async def working(self, text: str | None = None) -> None:
        await self._s._set_status(self._r, p.WORKING, text)

    async def artifact(self, name: str, *parts: dict, description: str = "",
                       metadata: dict | None = None) -> None:
        art = {"artifactId": p.new_id(), "name": name, "parts": list(parts)}
        if description:
            art["description"] = description
        if metadata:
            art["metadata"] = metadata
        self._r.task.setdefault("artifacts", []).append(art)
        await self._s._publish(self._r, {"artifactUpdate": {
            "taskId": self._r.task["id"], "contextId": self._r.task["contextId"],
            "artifact": art, "append": False, "lastChunk": True}})

    async def input_required(self, text: str, data: dict | None = None) -> None:
        await self._s._set_status(self._r, p.INPUT_REQUIRED, text, data)

    async def auth_required(self, text: str, data: dict | None = None) -> None:
        await self._s._set_status(self._r, p.AUTH_REQUIRED, text, data)

    async def complete(self, text: str | None = None, data: dict | None = None) -> None:
        await self._s._set_status(self._r, p.COMPLETED, text, data)

    async def fail(self, text: str) -> None:
        await self._s._set_status(self._r, p.FAILED, text)

    async def reject(self, text: str) -> None:
        await self._s._set_status(self._r, p.REJECTED, text)


# --- push notifications ---------------------------------------------------------------------------

def check_webhook_url(url: str, allow_hosts: frozenset[str] = frozenset()) -> None:
    """SSRF guard: a push URL is a request *this server* will make on a client's behalf."""
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if host in allow_hosts:
        return
    if u.scheme != "https":
        raise p.InvalidParams("push notification url must be https")
    if not host or host == "localhost" or host.endswith((".localhost", ".internal", ".local")):
        raise p.InvalidParams("push notification url host not allowed")
    with contextlib.suppress(ValueError):
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise p.InvalidParams("push notification url must not target a private address")


class PushSender:
    def __init__(self, http: httpx.AsyncClient, keys: KeyPair, issuer: str,
                 retries: int = 3, backoff_s: float = 0.2,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self.http, self.keys, self.issuer = http, keys, issuer
        self.retries, self.backoff_s, self.sleep = retries, backoff_s, sleep
        self.deliveries: list[dict] = []

    async def send(self, cfg: dict, event: dict) -> bool:
        body = json.dumps(event, separators=(",", ":")).encode()
        now = int(time.time())
        notice = self.keys.sign({"iss": self.issuer, "aud": cfg["url"], "iat": now,
                                 "exp": now + 300, "jti": new_jti(), "taskId": cfg["taskId"],
                                 "bodySha256": hashlib.sha256(body).hexdigest()},
                                typ="a2a-push+jwt")
        headers = {"Content-Type": "application/json", "X-A2A-Push-Signature": notice}
        if cfg.get("token"):
            headers["X-A2A-Notification-Token"] = cfg["token"]
        auth = cfg.get("authentication") or {}
        if auth.get("scheme") and auth.get("credentials"):
            headers["Authorization"] = f"{auth['scheme']} {auth['credentials']}"
        for attempt in range(self.retries + 1):
            try:
                r = await self.http.post(cfg["url"], content=body, headers=headers)
                if r.status_code < 300:
                    self.deliveries.append({"url": cfg["url"], "ok": True,
                                            "attempts": attempt + 1})
                    return True
                if 400 <= r.status_code < 500 and r.status_code != 429:
                    break  # the receiver rejected it; retrying will not help
            except httpx.TransportError:
                pass
            if attempt < self.retries:
                await self.sleep(self.backoff_s * 2 ** attempt)
        self.deliveries.append({"url": cfg["url"], "ok": False})
        return False


# --- server ---------------------------------------------------------------------------------------

@dataclass
class _Record:
    task: dict
    owner: str
    state: dict = field(default_factory=dict)
    subscribers: list[asyncio.Queue] = field(default_factory=list)
    push: dict[str, dict] = field(default_factory=dict)
    runner: asyncio.Task | None = None
    turn_done: asyncio.Event = field(default_factory=asyncio.Event)


class A2AServer:
    def __init__(self, *, card: dict, executor: Executor, verifier: TokenVerifier,
                 keys: KeyPair, push: PushSender | None = None,
                 extended_card: dict | None = None,
                 push_allow_hosts: frozenset[str] = frozenset()) -> None:
        self.card, self.extended_card = card, extended_card
        self.executor, self.verifier, self.keys = executor, verifier, keys
        self.push, self.push_allow_hosts = push, push_allow_hosts
        self.tasks: dict[str, _Record] = {}
        self._background: set[asyncio.Task] = set()

    # --- state machine & events -------------------------------------------------------------------
    async def _set_status(self, r: _Record, state: str, text: str | None = None,
                          data: dict | None = None) -> None:
        current = r.task["status"]["state"]
        if state not in p.TRANSITIONS.get(current, frozenset()):
            raise RuntimeError(f"illegal transition {current} -> {state}")
        status: dict[str, Any] = {"state": state, "timestamp": p.now_iso()}
        if text or data:
            parts = ([p.text_part(text)] if text else []) + ([p.data_part(data)] if data else [])
            msg = p.agent_message(*parts, task_id=r.task["id"], context_id=r.task["contextId"])
            status["message"] = msg
            r.task.setdefault("history", []).append(msg)
        r.task["status"] = status
        await self._publish(r, {"statusUpdate": {"taskId": r.task["id"],
                                                 "contextId": r.task["contextId"],
                                                 "status": status}})
        if state in p.TERMINAL | p.INTERRUPTED:
            r.turn_done.set()

    async def _publish(self, r: _Record, event: dict) -> None:
        for q in list(r.subscribers):
            q.put_nowait(event)
        if self.push:
            for cfg in r.push.values():
                t = asyncio.create_task(self.push.send(cfg, event))
                self._background.add(t)
                t.add_done_callback(self._background.discard)

    async def _run(self, r: _Record, message: dict, principal: Principal) -> None:
        ctx = RequestContext(copy.deepcopy(r.task), message, principal, r.state)
        updater = TaskUpdater(self, r)
        try:
            await self._set_status(r, p.WORKING)
            await self.executor.execute(ctx, updater)
            if r.task["status"]["state"] not in p.TERMINAL | p.INTERRUPTED:
                await updater.complete()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("executor failed for task %s", r.task["id"])
            if r.task["status"]["state"] not in p.TERMINAL:
                await self._set_status(r, p.FAILED, "The agent hit an internal error.")

    async def drain(self) -> None:
        """Wait for in-flight push deliveries (tests, shutdown)."""
        while self._background:
            await asyncio.gather(*list(self._background), return_exceptions=True)

    # --- helpers ----------------------------------------------------------------------------------
    def _get(self, task_id: Any, principal: Principal) -> _Record:
        r = self.tasks.get(task_id) if isinstance(task_id, str) else None
        if r is None or r.owner != principal.sub:
            raise p.TaskNotFound("task not found")
        return r

    @staticmethod
    def _snapshot(r: _Record, history_length: int | None = None) -> dict:
        t = copy.deepcopy(r.task)
        if history_length is not None:
            t["history"] = t.get("history", [])[-history_length:] if history_length else []
        return t

    def _prepare(self, params: dict, principal: Principal) -> tuple[_Record, dict, dict]:
        if not isinstance(params, dict):
            raise p.InvalidParams("params must be an object")
        msg = p.validate_message(params.get("message"))
        config = params.get("configuration") or {}
        if msg.get("taskId"):
            r = self._get(msg["taskId"], principal)
            state = r.task["status"]["state"]
            if state in p.TERMINAL:
                raise p.UnsupportedOperation(f"task is {state}; start a new task")
            if state not in p.INTERRUPTED:
                raise p.UnsupportedOperation("task is still working")
            if msg.get("contextId") and msg["contextId"] != r.task["contextId"]:
                raise p.InvalidParams("contextId does not match the task")
            r.turn_done = asyncio.Event()
        else:
            tid = p.new_id()
            r = _Record({"id": tid, "contextId": msg.get("contextId") or p.new_id(),
                         "status": {"state": p.SUBMITTED, "timestamp": p.now_iso()},
                         "history": [], "artifacts": []}, owner=principal.sub)
            self.tasks[tid] = r
        msg = {**msg, "taskId": r.task["id"], "contextId": r.task["contextId"]}
        r.task["history"].append(msg)
        if config.get("taskPushNotificationConfig"):
            self._store_push(r, config["taskPushNotificationConfig"])
        return r, msg, config

    def _store_push(self, r: _Record, cfg: dict) -> dict:
        if not self.push:
            raise p.PushNotificationNotSupported("push notifications are not supported")
        if not isinstance(cfg, dict) or not isinstance(cfg.get("url"), str):
            raise p.InvalidParams("push config needs a url")
        check_webhook_url(cfg["url"], self.push_allow_hosts)
        stored = {k: cfg[k] for k in ("url", "token", "authentication") if k in cfg}
        stored |= {"id": cfg.get("id") or p.new_id(), "taskId": r.task["id"]}
        r.push[stored["id"]] = stored
        return stored

    def _start(self, r: _Record, msg: dict, principal: Principal) -> None:
        r.runner = asyncio.create_task(self._run(r, msg, principal))

    # --- RPC methods ------------------------------------------------------------------------------
    async def send_message(self, params: dict, principal: Principal) -> dict:
        r, msg, config = self._prepare(params, principal)
        self._start(r, msg, principal)
        if not config.get("returnImmediately"):
            await r.turn_done.wait()
        return {"task": self._snapshot(r, config.get("historyLength"))}

    async def stream_message(self, params: dict, principal: Principal) -> AsyncIterator[dict]:
        r, msg, config = self._prepare(params, principal)
        q: asyncio.Queue = asyncio.Queue()
        r.subscribers.append(q)
        self._start(r, msg, principal)
        return self._drain_queue(r, q, first={"task": self._snapshot(
            r, config.get("historyLength"))})

    async def _drain_queue(self, r: _Record, q: asyncio.Queue, first: dict) -> AsyncIterator[dict]:
        try:
            yield first
            while True:
                event = await q.get()
                yield event
                st = event.get("statusUpdate", {}).get("status", {}).get("state")
                if st in p.TERMINAL | p.INTERRUPTED:
                    return
        finally:
            with contextlib.suppress(ValueError):
                r.subscribers.remove(q)

    async def subscribe(self, params: dict, principal: Principal) -> AsyncIterator[dict]:
        r = self._get(params.get("id"), principal)
        if r.task["status"]["state"] in p.TERMINAL | p.INTERRUPTED:
            raise p.UnsupportedOperation("task is not running; use GetTask")
        q: asyncio.Queue = asyncio.Queue()
        r.subscribers.append(q)
        return self._drain_queue(r, q, first={"task": self._snapshot(r)})

    async def get_task(self, params: dict, principal: Principal) -> dict:
        return self._snapshot(self._get(params.get("id"), principal), params.get("historyLength"))

    async def list_tasks(self, params: dict, principal: Principal) -> dict:
        rows = [r for r in self.tasks.values() if r.owner == principal.sub
                and (not params.get("contextId") or r.task["contextId"] == params["contextId"])
                and (not params.get("status") or r.task["status"]["state"] == params["status"])]
        rows.sort(key=lambda r: r.task["status"]["timestamp"], reverse=True)
        size = max(1, min(int(params.get("pageSize") or 50), 100))
        start = int(params.get("pageToken") or 0)
        page = rows[start:start + size]
        tasks = []
        for r in page:
            t = self._snapshot(r, params.get("historyLength"))
            if not params.get("includeArtifacts"):
                t.pop("artifacts", None)
            tasks.append(t)
        nxt = start + size
        return {"tasks": tasks, "nextPageToken": str(nxt) if nxt < len(rows) else "",
                "pageSize": size, "totalSize": len(rows)}

    async def cancel_task(self, params: dict, principal: Principal) -> dict:
        r = self._get(params.get("id"), principal)
        if r.task["status"]["state"] in p.TERMINAL:
            raise p.TaskNotCancelable(f"task is {r.task['status']['state']}")
        if r.runner and not r.runner.done():
            r.runner.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await r.runner
        await self._set_status(r, p.CANCELED, "Canceled at the client's request.")
        return self._snapshot(r)

    async def push_create(self, params: dict, principal: Principal) -> dict:
        r = self._get(params.get("taskId"), principal)
        return self._store_push(r, params)

    async def push_get(self, params: dict, principal: Principal) -> dict:
        r = self._get(params.get("taskId"), principal)
        cfg = r.push.get(params.get("id", ""))
        if cfg is None:
            raise p.InvalidParams("push notification config not found")
        return cfg

    async def push_list(self, params: dict, principal: Principal) -> dict:
        r = self._get(params.get("taskId"), principal)
        return {"configs": list(r.push.values()), "nextPageToken": ""}

    async def push_delete(self, params: dict, principal: Principal) -> dict:
        r = self._get(params.get("taskId"), principal)
        if r.push.pop(params.get("id", ""), None) is None:
            raise p.InvalidParams("push notification config not found")
        return {}

    async def extended_card_rpc(self, params: dict, principal: Principal) -> dict:
        if self.extended_card is None:
            raise p.ExtendedCardNotConfigured("no extended card")
        return self.extended_card

    METHODS: ClassVar[dict[str, str]] = {
        "SendMessage": "send_message", "GetTask": "get_task", "ListTasks": "list_tasks",
        "CancelTask": "cancel_task",
        "CreateTaskPushNotificationConfig": "push_create",
        "GetTaskPushNotificationConfig": "push_get",
        "ListTaskPushNotificationConfigs": "push_list",
        "DeleteTaskPushNotificationConfig": "push_delete",
        "GetExtendedAgentCard": "extended_card_rpc",
    }
    STREAMING: ClassVar[dict[str, str]] = {"SendStreamingMessage": "stream_message",
                                           "SubscribeToTask": "subscribe"}


def _rpc_error(rid: Any, err: p.A2AError) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": err.to_dict()}


def _sse(payload: dict) -> bytes:
    return f"data: {json.dumps(payload, separators=(',', ':'))}\n\n".encode()


def mount_a2a(app: FastAPI, server: A2AServer) -> None:
    """Add the Agent Card, JWKS and the JSON-RPC endpoint to a FastAPI app."""

    @app.get(p.CARD_PATH)
    def card() -> dict:
        return server.card

    @app.get(p.JWKS_PATH)
    def jwks() -> dict:
        return server.keys.jwks()

    @app.post(p.RPC_PATH, response_model=None)
    async def rpc(request: Request) -> JSONResponse | StreamingResponse:
        try:
            principal = await server.verifier.from_header(request.headers.get("authorization"))
        except AuthError as e:
            return JSONResponse({"error": e.error, "error_description": str(e)},
                                status_code=401, headers={
                                    "WWW-Authenticate": f'Bearer error="{e.error}"'})
        try:
            body = json.loads(await request.body())
        except ValueError:
            return JSONResponse(_rpc_error(None, p.ParseError("invalid JSON")))
        rid = body.get("id") if isinstance(body, dict) else None
        try:
            if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(
                    body.get("method"), str) or not isinstance(rid, str | int):
                raise p.InvalidRequest("not a JSON-RPC 2.0 request with an id")
            version = request.headers.get(p.VERSION_HEADER, "")
            if version.split(".")[0] != p.PROTOCOL_VERSION.split(".")[0]:
                raise p.VersionNotSupported(
                    f"this agent speaks A2A {p.PROTOCOL_VERSION}; send header "
                    f"{p.VERSION_HEADER}: {p.PROTOCOL_VERSION}")
            method, params = body["method"], body.get("params") or {}
            if method in server.STREAMING:
                stream = await getattr(server, server.STREAMING[method])(params, principal)

                async def events() -> AsyncIterator[bytes]:
                    try:
                        async for ev in stream:
                            yield _sse({"jsonrpc": "2.0", "id": rid, "result": ev})
                    except p.A2AError as e:
                        yield _sse(_rpc_error(rid, e))

                return StreamingResponse(events(), media_type="text/event-stream",
                                         headers={"Cache-Control": "no-store"})
            if method not in server.METHODS:
                raise p.MethodNotFound(f"unknown method {method}")
            result = await getattr(server, server.METHODS[method])(params, principal)
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": result})
        except p.A2AError as e:
            return JSONResponse(_rpc_error(rid, e))
        except (TypeError, ValueError) as e:
            return JSONResponse(_rpc_error(rid, p.InvalidParams(f"bad params: {e}")))
