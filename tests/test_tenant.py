"""Tenant: row- and field-level security on REST / RaaS / SOAP, XML safety, rate limits."""

from __future__ import annotations

import httpx
import pytest

from workmesh.auth.client import StaticTokenProvider
from workmesh.auth.keys import KeyPair, StaticJWKS
from workmesh.auth.verify import TokenVerifier
from workmesh.integration.connector import (
    BSVC,
    Forbidden,
    NotFound,
    SoapFault,
    TenantConnector,
    get_workers_envelope,
)
from workmesh.pii.audit import AuditLog
from workmesh.tenant.app import RateLimiter, create_tenant_app
from workmesh.tenant.security import TenantData
from workmesh.transport import MeshTransport

ISS = "http://auth.mesh"
pytestmark = pytest.mark.anyio


class Env:
    def __init__(self, dataset, limiter=None) -> None:
        self.keys = KeyPair()
        self.data = TenantData(dataset)
        self.audit = AuditLog()
        app = create_tenant_app(self.data, TokenVerifier(ISS, "tenant",
                                                         StaticJWKS(self.keys.jwks())),
                                self.audit, limiter)
        self.http = httpx.AsyncClient(transport=MeshTransport({"tenant.mesh": app}))
        self.per = dataset["personas"]

    def token(self, sub, scopes, act=None, client="hr-agent") -> str:
        import time

        now = int(time.time())
        claims = {"iss": ISS, "aud": "tenant", "sub": sub, "client_id": client,
                  "scope": " ".join(scopes), "iat": now, "exp": now + 300, "jti": f"j{now}"}
        if act:
            claims["act"] = act
        return self.keys.sign(claims, typ="at+jwt")

    def conn(self, sub, scopes, act=("concierge-agent",), client="hr-agent") -> TenantConnector:
        a = None
        for actor in reversed(act):
            a = {"sub": actor, **({"act": a} if a else {})}
        a = {"sub": client, **({"act": a} if a else {})} if act else None
        return TenantConnector("http://tenant.mesh", "lumora", self.http,
                               StaticTokenProvider(self.token(sub, scopes, a, client)))


@pytest.fixture
def env(dataset) -> Env:
    return Env(dataset)


async def test_delegated_token_never_gets_personal_or_sensitive_fields(env) -> None:
    me = await env.conn(env.per["manager"], ["hr.directory.read"]).worker("me")
    assert set(me["_fieldGroups"]) == {"directory"}
    assert "national_id" not in me and "bank_account" not in me and "date_of_birth" not in me


async def test_direct_self_service_sees_own_sensitive_fields(env) -> None:
    me = await env.conn(env.per["employee"], ["hr.directory.read"], act=()).worker("me")
    assert {"personal", "sensitive"} <= set(me["_fieldGroups"])
    other = await env.conn(env.per["employee"], ["hr.directory.read"], act=()).worker(
        env.per["manager"])
    assert "sensitive" not in other["_fieldGroups"]


async def test_manager_sees_team_leave_but_not_another_teams(env) -> None:
    mgr = env.per["manager"]
    conn = env.conn(mgr, ["hr.directory.read", "timeoff.read"])
    mine = await conn.raas("Team_Time_Off")
    assert {r["Employee_ID"] for r in mine} == set(env.data.org_below(mgr))
    other_mgr = next(m for m in env.data.reports_of if m != mgr and
                     env.data.workers[m]["job_level"] == 5)
    assert await conn.raas("Team_Time_Off", Manager_ID=other_mgr) == []


async def test_comp_needs_scope_and_relationship(env) -> None:
    mgr, emp = env.per["manager"], env.per["employee"]
    with pytest.raises(Forbidden) as e:
        await env.conn(mgr, ["hr.directory.read"]).raas("Compensation_Review")
    assert e.value.scope == "hr.comp.read"
    # An employee holding the scope (should never happen) still only sees themself.
    rows = await env.conn(emp, ["hr.directory.read", "hr.comp.read"]).raas(
        "Compensation_Review", Manager_ID=mgr)
    assert {r["Employee_ID"] for r in rows} <= {emp}


async def test_service_client_gets_directory_only(env) -> None:
    conn = env.conn("payroll-sync", ["hr.directory.read"], act=(), client="payroll-sync")
    w = await conn.worker(env.per["employee"])
    assert w["_fieldGroups"] == ["directory"]
    rid = next(iter(env.data.reports))
    with pytest.raises(Forbidden):  # no expenses scope
        await conn.expense_report(rid)
    forged = env.conn("payroll-sync", ["expenses.read"], act=(), client="payroll-sync")
    with pytest.raises(NotFound):  # and even with it, services see no expense rows
        await forged.expense_report(rid)


async def test_expense_report_invisible_to_unrelated_user_is_404(env) -> None:
    mgr = env.per["manager"]
    foreign = next(r for r in env.data.reports.values()
                   if r["worker_id"] not in env.data.org_below(mgr)
                   and r["worker_id"] != mgr and r["approver_id"] != mgr)
    with pytest.raises(NotFound):
        await env.conn(mgr, ["expenses.read"]).expense_report(foreign["id"])


async def test_only_the_approver_can_approve(env) -> None:
    from workmesh.integration.connector import Conflict

    mgr = env.per["manager"]
    pending = next(r for r in env.data.reports.values()
                   if r["approver_id"] == mgr and r["status"] == "Submitted")
    finance = env.per["finance"]
    with pytest.raises((Conflict, NotFound)):
        await env.conn(finance, ["expenses.read", "expenses.approve"]).approve(pending["id"],
                                                                                "c1")
    done = await env.conn(mgr, ["expenses.read", "expenses.approve"]).approve(pending["id"],
                                                                               "c2")
    assert done["status"] == "Approved" and done["approved_via"] == ["hr-agent",
                                                                     "concierge-agent"]
    with pytest.raises(Conflict):  # not twice
        await env.conn(mgr, ["expenses.read", "expenses.approve"]).approve(pending["id"], "c3")


async def test_soap_paging_and_compensation_response_group(env) -> None:
    conn = env.conn(env.per["manager"], ["hr.directory.read", "hr.comp.read"])
    rows, pages = await conn.soap_get_workers(page=1, count=50)
    assert pages == 4 and len(rows) == 50 and "compensation" not in rows[0]
    team = env.data.org_below(env.per["manager"])
    rows, _ = await conn.soap_get_workers(ids=[*team[:2], env.per["hr_partner"]],
                                          include_comp=True)
    with_comp = {r["id"] for r in rows if "compensation" in r}
    assert with_comp == set(team[:2])  # pay only for people the manager manages
    total = [w async for w in conn.iter_soap_workers(count=70)]
    assert len(total) == 200


async def test_soap_faults(env) -> None:
    conn = env.conn(env.per["manager"], ["hr.directory.read"])
    with pytest.raises(SoapFault, match="authorizationError"):
        await conn.soap_get_workers(include_comp=True)
    with pytest.raises(SoapFault, match="Invalid ID"):
        await conn.soap_get_workers(ids=["E99999"])


async def test_soap_rejects_xxe_and_entity_expansion(env) -> None:
    tok = env.token(env.per["manager"], ["hr.directory.read"])
    evil = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b'<x>&xxe;</x>')
    r = await env.http.post("http://tenant.mesh/ccx/service/lumora/Human_Resources/v45.0",
                            content=evil, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 500 and b"unsafe XML" in r.content
    assert b"root:" not in r.content
    ok = get_workers_envelope(["E10001"])
    assert BSVC.encode() in ok


async def test_raas_csv_matches_json(env) -> None:
    conn = env.conn(env.per["manager"], ["hr.directory.read", "timeoff.read"])
    js = await conn.raas("Team_Time_Off")
    csv_rows = await conn.raas("Team_Time_Off", fmt="csv")
    assert [r["Employee_ID"] for r in csv_rows] == [r["Employee_ID"] for r in js]


async def test_rate_limit_returns_429_with_retry_after(dataset) -> None:
    env = Env(dataset, limiter=RateLimiter(capacity=2, refill_per_s=0.5))
    tok = env.token(env.per["manager"], ["hr.directory.read"])
    url = "http://tenant.mesh/ccx/api/v1/lumora/workers/me"
    codes = [(await env.http.get(url, headers={"Authorization": f"Bearer {tok}"}))
             for _ in range(3)]
    assert [c.status_code for c in codes] == [200, 200, 429]
    assert int(codes[2].headers["Retry-After"]) >= 1


async def test_every_access_is_audited_with_the_delegation_chain(env) -> None:
    await env.conn(env.per["manager"], ["hr.directory.read", "timeoff.read"]).raas(
        "Team_Time_Off")
    e = env.audit.entries[-1]
    assert e["action"] == "raas.Team_Time_Off" and e["chain"] == ["hr-agent", "concierge-agent"]
    assert env.per["employee"] in env.audit.decrypt_subjects(e)
    assert env.per["employee"] not in str(e)  # subjects are encrypted, not in clear
    assert env.audit.verify()


async def test_ground_truth_is_never_served(env) -> None:
    assert not hasattr(env.data, "ground_truth")
    r = await env.http.get("http://tenant.mesh/healthz")
    assert "ground_truth" not in r.text
