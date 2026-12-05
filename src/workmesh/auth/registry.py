"""Scopes and registered OAuth clients.

The design rule: every hop can only *narrow* access. A user consents to scopes for the
concierge; the concierge may exchange that token only for the audiences and scopes listed here;
each specialist agent may exchange again only for the tenant, and only for the scopes its job
needs. `payroll-sync` is the one machine-to-machine client (no user, client credentials).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCOPES = {
    "hr.directory.read": "See names, job titles, teams and work contact details",
    "hr.comp.read": "See salaries and pay bands of people you manage",
    "timeoff.read": "See leave balances (yours, and your team's if you are a manager)",
    "expenses.read": "See expense reports you submitted or approve",
    "expenses.approve": "Approve expense reports on your behalf (always asks you first)",
}

# Audiences (resource indicators, RFC 8707): who a token is for.
CONCIERGE, HR_AGENT, EXPENSE_AGENT, TENANT = "concierge-agent", "hr-agent", "expense-agent", \
    "tenant"

MAX_DELEGATION_DEPTH = 2  # user -> concierge -> specialist -> tenant
EXCHANGED_TOKEN_TTL = 300
ACCESS_TOKEN_TTL = 900
REFRESH_TOKEN_TTL = 8 * 3600
CODE_TTL = 60


@dataclass(frozen=True)
class Client:
    client_id: str
    secret: str | None = None  # None -> public client (must use PKCE)
    redirect_uris: tuple[str, ...] = ()
    grant_types: frozenset[str] = frozenset()
    audiences: frozenset[str] = frozenset()  # for authorization_code / client_credentials
    # token exchange: audience -> the most this client may request for it
    exchange: dict[str, frozenset[str]] = field(default_factory=dict)
    cc_scopes: frozenset[str] = frozenset()  # client_credentials

    @property
    def public(self) -> bool:
        return self.secret is None


AUTH_CODE = "authorization_code"
REFRESH = "refresh_token"
CLIENT_CREDENTIALS = "client_credentials"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105


def default_clients(secrets: dict[str, str]) -> dict[str, Client]:
    """`secrets` maps confidential client ids to their secrets (from .env, never code)."""
    hr_scopes = frozenset({"hr.directory.read", "hr.comp.read", "timeoff.read"})
    exp_scopes = frozenset({"expenses.read", "expenses.approve", "hr.directory.read"})
    return {c.client_id: c for c in [
        Client("testdrive-app", None,
               redirect_uris=("http://127.0.0.1:8765/callback", "http://localhost:8765/callback"),
               grant_types=frozenset({AUTH_CODE, REFRESH}), audiences=frozenset({CONCIERGE})),
        Client(CONCIERGE, secrets[CONCIERGE], grant_types=frozenset({TOKEN_EXCHANGE}),
               exchange={HR_AGENT: hr_scopes, EXPENSE_AGENT: exp_scopes}),
        Client(HR_AGENT, secrets[HR_AGENT], grant_types=frozenset({TOKEN_EXCHANGE}),
               exchange={TENANT: hr_scopes}),
        Client(EXPENSE_AGENT, secrets[EXPENSE_AGENT], grant_types=frozenset({TOKEN_EXCHANGE}),
               exchange={TENANT: exp_scopes}),
        Client("payroll-sync", secrets["payroll-sync"],
               grant_types=frozenset({CLIENT_CREDENTIALS}), audiences=frozenset({TENANT}),
               cc_scopes=frozenset({"hr.directory.read"})),
    ]}
