"""OAuth client helpers: how a service *gets* tokens.

* `ExchangeTokenProvider` - an agent turns the token it received into a narrower token for the
  next hop (RFC 8693). One provider per (incoming token, audience); cached until shortly
  before expiry.
* `ClientCredentialsProvider` - a batch integration with no user.
* `authorization_code_login` - the PKCE dance a user-facing app does; the demo drives the
  demo IdP's consent form directly instead of a browser.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections.abc import Iterable
from urllib.parse import parse_qs, urlparse

import httpx

from workmesh.auth import registry as reg


class TokenError(Exception):
    def __init__(self, error: str, description: str = "") -> None:
        super().__init__(f"{error}: {description}")
        self.error, self.description = error, description


async def _token_request(http: httpx.AsyncClient, url: str, form: dict,
                         auth: tuple[str, str] | None) -> dict:
    r = await http.post(url, data=form, auth=auth)
    body = r.json()
    if r.status_code != 200:
        raise TokenError(body.get("error", str(r.status_code)), body.get("error_description", ""))
    return body


class _Cached:
    def __init__(self) -> None:
        self._token: str | None = None
        self._exp = 0.0
        self.scope = ""

    def _fresh(self) -> bool:
        return self._token is not None and time.time() < self._exp - 30

    def _store(self, body: dict) -> str:
        self._token, self._exp = body["access_token"], time.time() + body["expires_in"]
        self.scope = body.get("scope", "")
        return self._token


class ExchangeTokenProvider(_Cached):
    def __init__(self, http: httpx.AsyncClient, token_url: str, client_id: str, secret: str,
                 subject_token: str, audience: str, scopes: Iterable[str] | None = None) -> None:
        super().__init__()
        self.http, self.token_url, self.auth = http, token_url, (client_id, secret)
        self.subject_token, self.audience = subject_token, audience
        self.scopes = " ".join(sorted(scopes)) if scopes else ""

    async def token(self) -> str:
        return self._token if self._fresh() else await self.refresh()  # type: ignore[return-value]

    async def refresh(self) -> str:
        form = {"grant_type": reg.TOKEN_EXCHANGE, "subject_token": self.subject_token,
                "subject_token_type": reg.ACCESS_TOKEN_TYPE, "audience": self.audience}
        if self.scopes:
            form["scope"] = self.scopes
        return self._store(await _token_request(self.http, self.token_url, form, self.auth))


class ClientCredentialsProvider(_Cached):
    def __init__(self, http: httpx.AsyncClient, token_url: str, client_id: str, secret: str,
                 audience: str, scopes: Iterable[str] | None = None) -> None:
        super().__init__()
        self.http, self.token_url, self.auth = http, token_url, (client_id, secret)
        self.audience, self.scopes = audience, " ".join(sorted(scopes)) if scopes else ""

    async def token(self) -> str:
        return self._token if self._fresh() else await self.refresh()  # type: ignore[return-value]

    async def refresh(self) -> str:
        form = {"grant_type": reg.CLIENT_CREDENTIALS, "audience": self.audience}
        if self.scopes:
            form["scope"] = self.scopes
        return self._store(await _token_request(self.http, self.token_url, form, self.auth))


class StaticTokenProvider:
    def __init__(self, token: str) -> None:
        self._token = token

    async def token(self) -> str:
        return self._token

    async def refresh(self) -> str:
        return self._token


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
        b"=").decode()
    return verifier, challenge


async def authorization_code_login(http: httpx.AsyncClient, issuer: str, *, user: str,
                                   scopes: Iterable[str], client_id: str = "testdrive-app",
                                   redirect_uri: str = "http://127.0.0.1:8765/callback",
                                   resource: str = reg.CONCIERGE,
                                   untick: Iterable[str] = ()) -> dict:
    """Run authorization code + PKCE against the demo IdP; returns the token response."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(12)
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
         "scope": " ".join(scopes), "state": state, "code_challenge": challenge,
         "code_challenge_method": "S256", "resource": resource}
    page = await http.get(f"{issuer}/authorize", params=q)
    if page.status_code != 200:
        raise TokenError(page.json().get("error", "authorize_failed"),
                         page.json().get("error_description", ""))
    grant = [s for s in q["scope"].split() if s not in set(untick)]
    r = await http.post(f"{issuer}/authorize", data={**q, "user": user, "decision": "allow",
                                                     "grant": grant}, follow_redirects=False)
    params = parse_qs(urlparse(r.headers["location"]).query)
    if params.get("state") != [state]:
        raise TokenError("invalid_state", "state mismatch (CSRF)")
    if "error" in params:
        raise TokenError(params["error"][0])
    return await _token_request(http, f"{issuer}/token", {
        "grant_type": reg.AUTH_CODE, "code": params["code"][0], "redirect_uri": redirect_uri,
        "client_id": client_id, "code_verifier": verifier}, None)
