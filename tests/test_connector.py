"""Connector resilience against a scripted tenant (httpx.MockTransport, no network)."""

from __future__ import annotations

import httpx
import pytest

from workmesh.integration.connector import Forbidden, SoapFault, TenantConnector, TenantError

pytestmark = pytest.mark.anyio


class Tokens:
    def __init__(self) -> None:
        self.n = 0

    async def token(self) -> str:
        return f"t{self.n}"

    async def refresh(self) -> str:
        self.n += 1
        return f"t{self.n}"


def make(handler, **kw) -> tuple[TenantConnector, list[float], Tokens]:
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)

    tokens = Tokens()
    conn = TenantConnector("http://t", "lumora",
                           httpx.AsyncClient(transport=httpx.MockTransport(handler)), tokens,
                           sleep=sleep, **kw)
    return conn, sleeps, tokens


async def test_401_refreshes_token_once_then_succeeds() -> None:
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.headers["authorization"])
        if req.headers["authorization"] == "Bearer t0":
            return httpx.Response(401)
        return httpx.Response(200, json={"id": "E1"})

    conn, _, _ = make(handler)
    assert (await conn.worker("E1"))["id"] == "E1"
    assert seen == ["Bearer t0", "Bearer t1"]


async def test_persistent_401_does_not_loop() -> None:
    conn, _, tokens = make(lambda req: httpx.Response(401, text="no"))
    with pytest.raises(TenantError, match="401"):
        await conn.worker("E1")
    assert tokens.n == 1


async def test_429_honours_retry_after() -> None:
    calls = iter([httpx.Response(429, headers={"Retry-After": "3"}),
                  httpx.Response(200, json={"total": 0, "data": []})])
    conn, sleeps, _ = make(lambda req: next(calls))
    assert await conn.direct_reports() == []
    assert sleeps == [3.0]


async def test_503_backs_off_then_gives_up() -> None:
    conn, sleeps, _ = make(lambda req: httpx.Response(503, text="busy"), max_retries=3)
    with pytest.raises(TenantError, match="503"):
        await conn.worker("E1")
    assert len(sleeps) == 3 and all(s >= 0 for s in sleeps)


async def test_connection_errors_are_retried() -> None:
    state = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] < 3:
            raise httpx.ConnectError("down", request=req)
        return httpx.Response(200, json={"id": "E1"})

    conn, sleeps, _ = make(handler)
    assert (await conn.worker("E1"))["id"] == "E1" and len(sleeps) == 2


async def test_403_becomes_forbidden_with_the_missing_scope() -> None:
    conn, _, _ = make(lambda req: httpx.Response(
        403, json={}, headers={"WWW-Authenticate": 'Bearer error="insufficient_scope", '
                                                   'scope="hr.comp.read"'}))
    with pytest.raises(Forbidden) as e:
        await conn.raas("Compensation_Review")
    assert e.value.scope == "hr.comp.read"


async def test_soap_fault_is_parsed() -> None:
    fault = (b'<?xml version="1.0"?><e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/'
             b'envelope/"><e:Body><e:Fault><faultcode>SOAP-ENV:Client.validationError'
             b'</faultcode><faultstring>Invalid ID value</faultstring></e:Fault></e:Body>'
             b'</e:Envelope>')
    conn, _, _ = make(lambda req: httpx.Response(500, content=fault,
                                                 headers={"content-type": "text/xml"}))
    with pytest.raises(SoapFault, match="Invalid ID value"):
        await conn.soap_get_workers(ids=["E1"])


async def test_rest_paging_walks_every_page() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        off = int(req.url.params["offset"])
        data = [{"id": f"E{i}"} for i in range(off, min(off + 2, 5))]
        return httpx.Response(200, json={"total": 5, "data": data})

    conn, _, _ = make(handler)
    assert [w["id"] async for w in conn.iter_workers(page_size=2)] == [f"E{i}" for i in
                                                                      range(5)]
