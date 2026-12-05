"""Wire the whole mesh: authorization server, tenant, HR agent, expense agent, concierge.

`build_mesh(dataset)` runs it in-process (every call still real HTTP through MeshTransport);
`urls=` points the same services at real ports for `workmesh serve`.
"""

from __future__ import annotations

import os
import secrets as pysecrets
from dataclasses import dataclass

import httpx
from fastapi import FastAPI

from workmesh.a2a.server import A2AServer, PushSender, mount_a2a
from workmesh.agents import concierge, expense, hr
from workmesh.agents.common import MeshConfig, build_card
from workmesh.agents.llm import PrivacyGateway
from workmesh.auth.keys import KeyPair, RemoteJWKS
from workmesh.auth.registry import default_clients
from workmesh.auth.server import AuthorizationServer, create_auth_app
from workmesh.auth.verify import TokenVerifier
from workmesh.pii.audit import AuditLog
from workmesh.pii.detect import PIIDetector
from workmesh.tenant.app import RateLimiter, create_tenant_app
from workmesh.tenant.security import TenantData
from workmesh.transport import MeshTransport

IN_PROCESS = {"auth": "http://auth.mesh", "tenant": "http://tenant.mesh",
              "hr-agent": "http://hr.mesh", "expense-agent": "http://expense.mesh",
              "concierge-agent": "http://concierge.mesh"}
CONFIDENTIAL = ("concierge-agent", "hr-agent", "expense-agent", "payroll-sync")


def client_secrets() -> dict[str, str]:
    """From the environment (WORKMESH_SECRET_HR_AGENT, ...) or random per run."""
    return {c: os.environ.get("WORKMESH_SECRET_" + c.upper().replace("-", "_"))
            or pysecrets.token_urlsafe(24) for c in CONFIDENTIAL}


@dataclass
class Mesh:
    cfg: MeshConfig
    http: httpx.AsyncClient
    auth: AuthorizationServer
    data: TenantData
    audit: AuditLog
    apps: dict[str, FastAPI]
    agents: dict[str, A2AServer]
    llm: PrivacyGateway
    dataset: dict

    async def aclose(self) -> None:
        for a in self.agents.values():
            await a.drain()
        await self.http.aclose()


def build_mesh(dataset: dict, *, llm: PrivacyGateway | None = None,
               urls: dict[str, str] | None = None, http: httpx.AsyncClient | None = None,
               push_allow_hosts: frozenset[str] = frozenset({"hooks.mesh"}),
               limiter: RateLimiter | None = None) -> Mesh:
    urls = urls or IN_PROCESS
    transport = MeshTransport() if http is None else None
    http = http or httpx.AsyncClient(transport=transport, timeout=30)
    data = TenantData(dataset)
    secrets = client_secrets()
    auth = AuthorizationServer(urls["auth"], default_clients(secrets),
                               {w: data.display_name(w) for w in data.workers},
                               data.entitlements)
    cfg = MeshConfig(issuer=urls["auth"], tenant_url=urls["tenant"], tenant=data.meta["tenant"],
                     agent_urls={k: urls[k] for k in ("hr-agent", "expense-agent",
                                                      "concierge-agent")},
                     secrets=secrets, push_allow_hosts=push_allow_hosts)
    # In one process the resource servers can see revocations directly; split across
    # processes they would call the introspection endpoint instead.
    revoked = auth.revoked_jti.__contains__

    def verifier(audience: str) -> TokenVerifier:
        return TokenVerifier(urls["auth"], audience,
                             RemoteJWKS(f"{urls['auth']}/jwks.json", http), is_revoked=revoked)

    audit = AuditLog()
    llm = llm or PrivacyGateway.from_env()
    # Agents get a names-only detector (the directory); never home addresses or IDs.
    detector = PIIDetector(n for w in dataset["workers"] for n in (
        f"{w['legal_name']['first']} {w['legal_name']['last']}",
        f"{w['preferred_name']} {w['legal_name']['last']}"))

    apps: dict[str, FastAPI] = {"auth": create_auth_app(auth),
                                "tenant": create_tenant_app(data, verifier("tenant"), audit,
                                                            limiter)}
    agents: dict[str, A2AServer] = {}
    specs = {
        "hr-agent": ("HR agent", "Team, leave and pay-band questions about the people you "
                     "manage, answered from the HCM.", hr.SKILLS, hr.EXTENDED_SKILLS,
                     hr.HRExecutor(cfg, http), False),
        "expense-agent": ("Expense agent", "Checks expense reports against policy and "
                          "approves clean ones after you confirm.", expense.SKILLS, [],
                          expense.ExpenseExecutor(cfg, http, detector, llm), False),
        "concierge-agent": ("Lumora assistant", "Your HR & Finance assistant. Delegates to "
                            "specialist agents over A2A.", concierge.SKILLS, [],
                            concierge.ConciergeExecutor(cfg, http, detector, llm), True),
    }
    for agent_id, (name, desc, skills, extra, executor, user_facing) in specs.items():
        keys = KeyPair()
        kw = dict(agent_id=agent_id, name=name, description=desc, base_url=urls[agent_id],
                  issuer=urls["auth"], keys=keys, user_facing=user_facing)
        server = A2AServer(card=build_card(skills=skills, **kw),
                           extended_card=build_card(skills=skills + extra, **kw),
                           executor=executor, verifier=verifier(agent_id), keys=keys,
                           push=PushSender(http, keys, urls[agent_id]),
                           push_allow_hosts=push_allow_hosts)
        app = FastAPI(title=name)
        mount_a2a(app, server)
        apps[agent_id], agents[agent_id] = app, server

    if transport is not None:
        for key, app in apps.items():
            transport.add(httpx.URL(urls[key]).host, app)
    return Mesh(cfg, http, auth, data, audit, apps, agents, llm, dataset)
