"""A2A protocol: card, JSON-RPC errors, lifecycle, streaming, push, ownership, SDK interop."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time

import httpx
import jwt
import pytest
from fastapi import FastAPI, Request

from workmesh.a2a import protocol as p
from workmesh.a2a.client import A2AClient, A2AClientError, fetch_card
from workmesh.a2a.server import A2AServer, PushSender, check_webhook_url, mount_a2a
from workmesh.agents.common import build_card
from workmesh.auth.keys import KeyPair, StaticJWKS
from workmesh.auth.verify import TokenVerifier
from workmesh.transport import MeshTransport

ISS = "http://auth.mesh"
pytestmark = pytest.mark.anyio


class Script:
    async def execute(self, ctx, u) -> None:
        text = ctx.text
        if ctx.state.get("asked"):
            await u.complete(f"thanks for: {text}")
        elif text.startswith("echo "):
            await u.working("echoing")
            await u.artifact("echo", p.text_part(text[5:]), metadata={"n": 1})
            await u.complete(text[5:])
        elif text == "ask":
            ctx.state["asked"] = True
            await u.input_required("which one?", {"options": ["a", "b"]})
        elif text == "slow":
            await u.working("thinking")
            await asyncio.sleep(30)
        elif text == "boom":
            raise RuntimeError("secret internal detail")
        elif text == "illegal":
            await u.complete("done")
            await u.working("again")


class Env:
    def __init__(self) -> None:
        self.issuer_keys, self.agent_keys = KeyPair(), KeyPair()
        self.hooks: list[tuple[dict, dict]] = []
        transport = MeshTransport()
        self.http = httpx.AsyncClient(transport=transport)
        skills = [{"id": "echo", "name": "Echo", "description": "echoes",
                   "scopes": ["timeoff.read"]}]
        kw = dict(agent_id="test-agent", name="Test", description="t",
                  base_url="http://agent.mesh", issuer=ISS, keys=self.agent_keys)
        self.server = A2AServer(
            card=build_card(skills=skills, **kw),
            extended_card=build_card(skills=[*skills, {"id": "secret", "name": "S",
                                                       "description": "s"}], **kw),
            executor=Script(), keys=self.agent_keys,
            verifier=TokenVerifier(ISS, "test-agent", StaticJWKS(self.issuer_keys.jwks())),
            push=PushSender(self.http, self.agent_keys, "http://agent.mesh", backoff_s=0),
            push_allow_hosts=frozenset({"hooks.mesh"}))
        app = FastAPI()
        mount_a2a(app, self.server)
        hooks = FastAPI()

        @hooks.post("/hook")
        async def hook(request: Request) -> dict:
            self.hooks.append((dict(request.headers), json.loads(await request.body())))
            return {}

        transport.add("agent.mesh", app)
        transport.add("hooks.mesh", hooks)

    def token(self, sub="E1", aud="test-agent") -> str:
        now = int(time.time())
        return self.issuer_keys.sign({"iss": ISS, "aud": aud, "sub": sub, "client_id": "c",
                                      "scope": "timeoff.read", "iat": now, "exp": now + 300,
                                      "jti": f"{sub}{now}"}, typ="at+jwt")

    async def client(self, sub="E1") -> A2AClient:
        card = await fetch_card(self.http, "http://agent.mesh")
        tok = self.token(sub)

        async def t() -> str:
            return tok

        return A2AClient(self.http, card, t)

    async def raw(self, body, headers=None, token=True) -> httpx.Response:
        h = {p.VERSION_HEADER: "1.0", **(headers or {})}
        if token:
            h["Authorization"] = f"Bearer {self.token()}"
        return await self.http.post("http://agent.mesh/a2a", content=json.dumps(body)
                                    if not isinstance(body, bytes) else body, headers=h)


@pytest.fixture
def env() -> Env:
    return Env()


def msg(text: str, **kw) -> dict:
    return p.user_message(p.text_part(text), **kw)


async def test_card_is_signed_and_tampering_is_detected(env) -> None:
    card = await fetch_card(env.http, "http://agent.mesh")
    assert card["capabilities"] == {"streaming": True, "pushNotifications": True,
                                    "extendedAgentCard": True}
    assert card["supportedInterfaces"][0] == {"url": "http://agent.mesh/a2a",
                                              "protocolBinding": "JSONRPC",
                                              "protocolVersion": "1.0"}
    pub = await StaticJWKS(env.agent_keys.jwks()).key(env.agent_keys.kid)
    assert p.verify_card(card, pub)
    assert not p.verify_card({**card, "name": "Evil twin"}, pub)


async def test_extended_card_needs_auth_and_shows_more(env) -> None:
    c = await env.client()
    ext = await c.extended_card()
    assert {s["id"] for s in ext["skills"]} == {"echo", "secret"}
    assert "secret" not in {s["id"] for s in c.card["skills"]}
    r = await env.raw({"jsonrpc": "2.0", "id": 1, "method": "GetExtendedAgentCard"},
                      token=False)
    assert r.status_code == 401


@pytest.mark.parametrize("body,code", [
    (b"{not json", -32700),
    ({"jsonrpc": "1.0", "id": 1, "method": "GetTask"}, -32600),
    ({"jsonrpc": "2.0", "id": 1, "method": "DoMagic", "params": {}}, -32601),
    ({"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {}}}, -32602),
    ({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "nope"}}, -32001),
    ({"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {
        "messageId": "m", "role": "ROLE_USER", "parts": [{"url": "http://x/f.pdf"}]}}},
     -32005),
])
async def test_jsonrpc_errors(env, body, code) -> None:
    r = await env.raw(body)
    assert r.status_code == 200 and r.json()["error"]["code"] == code


async def test_missing_version_header_is_version_not_supported(env) -> None:
    r = await env.http.post("http://agent.mesh/a2a", json={"jsonrpc": "2.0", "id": 1,
                                                           "method": "ListTasks"},
                            headers={"Authorization": f"Bearer {env.token()}"})
    assert r.json()["error"]["code"] == -32009


async def test_token_for_another_audience_is_401(env) -> None:
    r = await env.http.post("http://agent.mesh/a2a", json={"jsonrpc": "2.0", "id": 1,
                                                           "method": "ListTasks"},
                            headers={"Authorization": f"Bearer {env.token(aud='hr-agent')}",
                                     p.VERSION_HEADER: "1.0"})
    assert r.status_code == 401 and "WWW-Authenticate" in r.headers


async def test_send_completes_with_artifact_and_history(env) -> None:
    c = await env.client()
    task = await c.send(msg("echo hello"))
    assert task["status"]["state"] == p.COMPLETED
    assert p.message_text(task["status"]["message"]) == "hello"
    assert task["artifacts"][0]["parts"] == [{"text": "hello"}]
    assert next(m["role"] for m in task["history"]) == p.ROLE_USER
    short = await c.get_task(task["id"], history_length=1)
    assert len(short["history"]) == 1


async def test_input_required_then_resume_then_terminal_is_immutable(env) -> None:
    c = await env.client()
    t = await c.send(msg("ask"))
    assert t["status"]["state"] == p.INPUT_REQUIRED
    assert p.message_data(t["status"]["message"]) == {"options": ["a", "b"]}
    t2 = await c.send(msg("b", task_id=t["id"], context_id=t["contextId"]))
    assert t2["id"] == t["id"] and t2["status"]["state"] == p.COMPLETED
    with pytest.raises(A2AClientError) as e:
        await c.send(msg("more", task_id=t["id"]))
    assert e.value.code == -32004


async def test_streaming_event_order(env) -> None:
    c = await env.client()
    events = [ev async for ev in c.stream(msg("echo hi"))]
    kinds = [next(iter(e)) for e in events]
    assert kinds[0] == "task" and kinds[-1] == "statusUpdate"
    states = [e["statusUpdate"]["status"]["state"] for e in events if "statusUpdate" in e]
    assert states[0] == p.WORKING and states[-1] == p.COMPLETED
    assert "artifactUpdate" in kinds


async def test_cancel_running_task_and_not_cancelable_after(env) -> None:
    c = await env.client()
    t = await c.send(msg("slow"), returnImmediately=True)
    assert t["status"]["state"] in (p.SUBMITTED, p.WORKING)
    await asyncio.sleep(0.05)
    canceled = await c.cancel(t["id"])
    assert canceled["status"]["state"] == p.CANCELED
    with pytest.raises(A2AClientError) as e:
        await c.cancel(t["id"])
    assert e.value.code == -32002


async def test_executor_crash_fails_without_leaking_details(env) -> None:
    t = await (await env.client()).send(msg("boom"))
    assert t["status"]["state"] == p.FAILED
    assert "secret internal detail" not in json.dumps(t)


async def test_illegal_transition_is_refused(env) -> None:
    t = await (await env.client()).send(msg("illegal"))
    assert t["status"]["state"] == p.COMPLETED  # stays terminal


async def test_tasks_are_private_to_their_user(env) -> None:
    alice, bob = await env.client("E1"), await env.client("E2")
    t = await alice.send(msg("echo private"))
    for call in (bob.get_task(t["id"]), bob.cancel(t["id"])):
        with pytest.raises(A2AClientError) as e:
            await call
        assert e.value.code == -32001
    assert (await bob.call("ListTasks", {}))["totalSize"] == 0
    assert (await alice.call("ListTasks", {}))["totalSize"] == 1


async def test_list_tasks_paging_and_filters(env) -> None:
    c = await env.client()
    ctx = p.new_id()
    for i in range(5):
        await c.send(msg(f"echo {i}", context_id=ctx))
    page = await c.call("ListTasks", {"contextId": ctx, "pageSize": 2})
    assert len(page["tasks"]) == 2 and page["totalSize"] == 5 and page["nextPageToken"]
    rest = await c.call("ListTasks", {"contextId": ctx, "pageSize": 10,
                                      "pageToken": page["nextPageToken"]})
    assert len(rest["tasks"]) == 3 and "artifacts" not in rest["tasks"][0]


async def test_push_notifications_are_authenticated_and_signed(env) -> None:
    c = await env.client()
    t = await c.send(msg("ask"))
    cfg = await c.set_push(t["id"], "http://hooks.mesh/hook", "client-secret-token")
    await c.send(msg("a", task_id=t["id"]))
    await env.server.drain()
    assert env.hooks, "no push delivered"
    headers, body = env.hooks[-1]
    assert headers["x-a2a-notification-token"] == "client-secret-token"
    assert body["statusUpdate"]["status"]["state"] == p.COMPLETED
    notice = jwt.decode(headers["x-a2a-push-signature"],
                        await StaticJWKS(env.agent_keys.jwks()).key(env.agent_keys.kid),
                        algorithms=["RS256"], audience="http://hooks.mesh/hook")
    assert notice["taskId"] == t["id"] == cfg["taskId"]
    assert notice["bodySha256"] == hashlib.sha256(
        json.dumps(body, separators=(",", ":")).encode()).hexdigest()
    listed = await c.call("ListTaskPushNotificationConfigs", {"taskId": t["id"]})
    assert [x["id"] for x in listed["configs"]] == [cfg["id"]]


@pytest.mark.parametrize("url", [
    "http://hooks.example/cb", "https://localhost/cb", "https://127.0.0.1/cb",
    "https://10.0.0.5/cb", "https://169.254.169.254/latest/meta-data", "https://db.internal/x",
])
def test_push_url_ssrf_guard(url) -> None:
    with pytest.raises(p.InvalidParams):
        check_webhook_url(url)


def test_push_url_allowed() -> None:
    check_webhook_url("https://hooks.partner.example/a2a")
    check_webhook_url("http://hooks.mesh/hook", frozenset({"hooks.mesh"}))


# --- interoperability: the official a2a-sdk client talks to this hand-written server ---------

async def test_official_sdk_client_interop(env) -> None:
    from a2a.client import ClientConfig, create_client
    from a2a.types import GetTaskRequest, Message, Part, Role, SendMessageRequest

    http = httpx.AsyncClient(transport=env.http._transport,
                             headers={"Authorization": f"Bearer {env.token()}"})
    for streaming in (False, True):
        client = await create_client("http://agent.mesh",
                                     client_config=ClientConfig(httpx_client=http,
                                                                streaming=streaming))
        req = SendMessageRequest(message=Message(message_id=p.new_id(), role=Role.ROLE_USER,
                                                 parts=[Part(text="echo sdk")]))
        events = [ev async for ev in client.send_message(req)]
        last = events[-1]
        task_id = (last.task.id if last.HasField("task") else
                   last.status_update.task_id)
        task = await client.get_task(GetTaskRequest(id=task_id))
        assert task.status.state == 3  # TASK_STATE_COMPLETED
        assert task.artifacts[0].parts[0].text == "sdk"
