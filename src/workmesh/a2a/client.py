"""A2A client: discover an agent by its card, then delegate tasks to it.

Used by the concierge to call the specialist agents. Discovery checks what a careful client
should: the card's signature against the agent's JWKS, and that it offers a JSON-RPC interface
for protocol 1.0. Streaming parses Server-Sent Events by hand (`data:` lines, blank-line
terminated).
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx
from jwt.utils import base64url_decode

from workmesh.a2a import protocol as p
from workmesh.auth.keys import StaticJWKS


class A2AClientError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.data = code, message, data


async def fetch_card(http: httpx.AsyncClient, base_url: str, *,
                     require_signature: bool = True) -> dict:
    base = base_url.rstrip("/")
    card = (await http.get(base + p.CARD_PATH)).raise_for_status().json()
    if require_signature:
        jwks = (await http.get(base + p.JWKS_PATH)).raise_for_status().json()
        sigs = card.get("signatures") or []
        if not sigs:
            raise A2AClientError(0, "agent card is not signed")
        kid = json.loads(base64url_decode(sigs[0]["protected"])).get("kid", "")
        key = await StaticJWKS(jwks).key(kid)
        if not p.verify_card(card, key):
            raise A2AClientError(0, "agent card signature does not verify")
    if not any(i.get("protocolBinding") == "JSONRPC" and
               str(i.get("protocolVersion", "")).startswith("1.")
               for i in card.get("supportedInterfaces", [])):
        raise A2AClientError(0, "agent offers no JSON-RPC 1.x interface")
    return card


def rpc_url(card: dict) -> str:
    return next(i["url"] for i in card["supportedInterfaces"]
                if i.get("protocolBinding") == "JSONRPC"
                and str(i.get("protocolVersion", "")).startswith("1."))


class A2AClient:
    def __init__(self, http: httpx.AsyncClient, card: dict,
                 token: Callable[[], Awaitable[str]]) -> None:
        self.http, self.card, self.token = http, card, token
        self.url = rpc_url(card)
        self._ids = 0

    async def _headers(self) -> dict:
        return {"Authorization": f"Bearer {await self.token()}",
                p.VERSION_HEADER: p.PROTOCOL_VERSION}

    def _body(self, method: str, params: dict) -> dict:
        self._ids += 1
        return {"jsonrpc": "2.0", "id": self._ids, "method": method, "params": params}

    async def call(self, method: str, params: dict) -> Any:
        r = await self.http.post(self.url, json=self._body(method, params),
                                 headers=await self._headers())
        if r.status_code == 401:
            raise A2AClientError(401, "unauthorized", r.json())
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            e = body["error"]
            raise A2AClientError(e["code"], e["message"], e.get("data"))
        return body["result"]

    async def send(self, message: dict, **configuration: Any) -> dict:
        params: dict = {"message": message}
        if configuration:
            params["configuration"] = configuration
        return (await self.call("SendMessage", params))["task"]

    async def stream(self, message: dict, method: str = "SendStreamingMessage",
                     params: dict | None = None) -> AsyncIterator[dict]:
        body = self._body(method, params if params is not None else {"message": message})
        async with self.http.stream("POST", self.url, json=body,
                                    headers=await self._headers()) as r:
            if r.status_code == 401:
                raise A2AClientError(401, "unauthorized")
            r.raise_for_status()
            buf: list[str] = []
            async for line in r.aiter_lines():
                if line.startswith("data:"):
                    buf.append(line[5:].strip())
                elif not line and buf:
                    event = json.loads("\n".join(buf))
                    buf = []
                    if "error" in event:
                        e = event["error"]
                        raise A2AClientError(e["code"], e["message"], e.get("data"))
                    yield event["result"]

    async def subscribe(self, task_id: str) -> AsyncIterator[dict]:
        async for ev in self.stream({}, method="SubscribeToTask", params={"id": task_id}):
            yield ev

    async def get_task(self, task_id: str, history_length: int | None = None) -> dict:
        params: dict = {"id": task_id}
        if history_length is not None:
            params["historyLength"] = history_length
        return await self.call("GetTask", params)

    async def cancel(self, task_id: str) -> dict:
        return await self.call("CancelTask", {"id": task_id})

    async def set_push(self, task_id: str, url: str, token: str) -> dict:
        return await self.call("CreateTaskPushNotificationConfig",
                               {"taskId": task_id, "url": url, "token": token})

    async def extended_card(self) -> dict:
        return await self.call("GetExtendedAgentCard", {})


def state_of(task: dict) -> str:
    return task["status"]["state"]


def status_text(task: dict) -> str:
    msg = task["status"].get("message") or {}
    return p.message_text(msg)


def status_data(task: dict) -> dict:
    return p.message_data(task["status"].get("message") or {})
