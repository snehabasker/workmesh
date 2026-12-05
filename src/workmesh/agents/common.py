"""What every agent in the mesh shares: config, its Agent Card, and a least-privilege tenant
connector per skill (token exchange asks only for the scopes that skill needs)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

import httpx

from workmesh.a2a import protocol as p
from workmesh.auth import registry as reg
from workmesh.auth.client import ExchangeTokenProvider
from workmesh.auth.keys import KeyPair
from workmesh.auth.verify import Principal
from workmesh.integration.connector import TenantConnector


@dataclass
class MeshConfig:
    issuer: str
    tenant_url: str
    tenant: str
    agent_urls: dict[str, str]  # client id -> base url
    secrets: dict[str, str]
    push_allow_hosts: frozenset[str] = field(default_factory=frozenset)

    @property
    def token_url(self) -> str:
        return f"{self.issuer}/token"


def tenant_connector(cfg: MeshConfig, http: httpx.AsyncClient, agent_id: str,
                     principal: Principal, scopes: Iterable[str]) -> TenantConnector:
    tokens = ExchangeTokenProvider(http, cfg.token_url, agent_id, cfg.secrets[agent_id],
                                   principal.token, reg.TENANT, scopes)
    return TenantConnector(cfg.tenant_url, cfg.tenant, http, tokens)


def build_card(*, agent_id: str, name: str, description: str, base_url: str, issuer: str,
               skills: list[dict], keys: KeyPair, user_facing: bool = False) -> dict:
    scopes = sorted({s for sk in skills for s in sk.get("scopes", [])})
    if user_facing:
        flows = {"authorizationCode": {
            "authorizationUrl": f"{issuer}/authorize", "tokenUrl": f"{issuer}/token",
            "scopes": {s: reg.SCOPES[s] for s in scopes}, "pkceRequired": True}}
        how = ("Sign the user in with authorization code + PKCE, resource=" + agent_id)
    else:
        flows = {"clientCredentials": {"tokenUrl": f"{issuer}/token",
                                       "scopes": {s: reg.SCOPES[s] for s in scopes}}}
        how = ("Delegated calls only: exchange the user's token at the token endpoint "
               f"(RFC 8693) for audience={agent_id}. The token's subject is the user.")
    card = {
        "name": name,
        "description": description,
        "version": "0.1.0",
        "supportedInterfaces": [{"url": base_url.rstrip("/") + p.RPC_PATH,
                                 "protocolBinding": "JSONRPC",
                                 "protocolVersion": p.PROTOCOL_VERSION}],
        "provider": {"organization": "workmesh demo (synthetic tenant)",
                     "url": base_url},
        "capabilities": {"streaming": True, "pushNotifications": True,
                         "extendedAgentCard": True},
        "securitySchemes": {"oauth": {"oauth2SecurityScheme": {
            "description": how, "flows": flows,
            "oauth2MetadataUrl": f"{issuer}/.well-known/oauth-authorization-server"}}},
        "securityRequirements": [{"schemes": {"oauth": {"list": scopes}}}],
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": [{
            "id": s["id"], "name": s["name"], "description": s["description"],
            "tags": s.get("tags", []), "examples": s.get("examples", []),
            "inputModes": ["text/plain", "application/json"],
            "outputModes": ["text/plain", "application/json"],
            "securityRequirements": [{"schemes": {"oauth": {"list": s.get("scopes", [])}}}],
        } for s in skills],
    }
    return p.sign_card(card, keys)
