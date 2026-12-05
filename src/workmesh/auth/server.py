"""OAuth 2.0 authorization server for the mesh.

Grants:
* authorization_code + PKCE (S256 only; RFC 7636) - a person signs in and consents, per scope;
* refresh_token with rotation and reuse detection (OAuth 2.0 Security BCP) - replaying a
  used refresh token revokes the whole family;
* token exchange (RFC 8693) - an agent swaps the token it *received* for a narrower token for
  the next hop, recording itself in the nested `act` claim;
* client_credentials - machine-to-machine (`payroll-sync`), no user.

Plus RFC 8414 metadata, JWKS, revocation (RFC 7009) and introspection (RFC 7662).

Sign-in is a demo identity provider (pick a persona, no password): in production this step is
the company IdP via OIDC; everything after it - consent, scopes, delegation - is the real thing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlencode

import jwt
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from workmesh.auth import registry as reg
from workmesh.auth.keys import KeyPair, StaticJWKS, new_jti
from workmesh.auth.verify import ACCESS_TOKEN_TYP, AuthError, TokenVerifier, actors_of


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400) -> None:
        super().__init__(description)
        self.error, self.description, self.status = error, description, status


@dataclass
class _Code:
    client_id: str
    redirect_uri: str
    user: str
    scopes: frozenset[str]
    audience: str
    challenge: str
    expires: float
    used: bool = False
    family: str | None = None


@dataclass
class _Refresh:
    family: str
    client_id: str
    user: str
    scopes: frozenset[str]
    audience: str
    expires: float
    used: bool = False


def pkce_s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
        b"=").decode()


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthorizationServer:
    def __init__(self, issuer: str, clients: dict[str, reg.Client],
                 users: dict[str, str], entitlements: Callable[[str], set[str]],
                 keys: KeyPair | None = None, clock: Callable[[], float] = time.time) -> None:
        self.issuer, self.clients, self.users = issuer.rstrip("/"), clients, users
        self.entitlements, self.keys, self.clock = entitlements, keys or KeyPair(), clock
        self.codes: dict[str, _Code] = {}
        self.refresh: dict[str, _Refresh] = {}  # sha256(token) -> record
        self.revoked_families: set[str] = set()
        self.revoked_jti: set[str] = set()
        self.events: list[dict] = []  # security events (for the audit view and tests)

    # --- helpers ---------------------------------------------------------------------------------
    def _event(self, kind: str, **kw) -> None:
        self.events.append({"at": self.clock(), "event": kind, **kw})

    def _client(self, client_id: str | None, secret: str | None) -> reg.Client:
        client = self.clients.get(client_id or "")
        if client is None:
            raise OAuthError("invalid_client", "unknown client", 401)
        if not client.public and not (secret and hmac.compare_digest(secret, client.secret or "")):
            raise OAuthError("invalid_client", "client authentication failed", 401)
        return client

    def mint(self, *, sub: str, aud: str, client_id: str, scopes: frozenset[str],
             ttl: int, act: dict | None = None, max_exp: float | None = None) -> dict:
        now = int(self.clock())
        exp = now + ttl if max_exp is None else min(now + ttl, int(max_exp))
        claims = {"iss": self.issuer, "sub": sub, "aud": aud, "client_id": client_id,
                  "scope": " ".join(sorted(scopes)), "iat": now, "exp": exp, "jti": new_jti()}
        if act:
            claims["act"] = act
        token = self.keys.sign(claims, typ=ACCESS_TOKEN_TYP)
        return {"access_token": token, "token_type": "Bearer", "expires_in": exp - now,
                "scope": claims["scope"]}

    def _new_refresh(self, family: str, code: _Code | _Refresh, client_id: str) -> str:
        token = "rt_" + secrets.token_urlsafe(32)
        self.refresh[_h(token)] = _Refresh(family, client_id, code.user, code.scopes,
                                           code.audience, self.clock() + reg.REFRESH_TOKEN_TTL)
        return token

    def revoke_family(self, family: str, reason: str) -> None:
        self.revoked_families.add(family)
        self._event("refresh_family_revoked", family=family, reason=reason)

    # --- authorization endpoint ------------------------------------------------------------------
    def validate_authorize(self, q: dict[str, str]) -> tuple[reg.Client, frozenset[str], str]:
        client = self.clients.get(q.get("client_id", ""))
        if client is None or reg.AUTH_CODE not in client.grant_types:
            raise OAuthError("unauthorized_client", "unknown client or grant not allowed")
        if q.get("redirect_uri") not in client.redirect_uris:  # exact match, no prefixes
            raise OAuthError("invalid_request", "redirect_uri not registered")
        if q.get("response_type") != "code":
            raise OAuthError("unsupported_response_type", "only response_type=code")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            raise OAuthError("invalid_request", "PKCE with S256 is required")
        audience = q.get("resource", "")
        if audience not in client.audiences:
            raise OAuthError("invalid_target", "resource not allowed for this client")
        requested = frozenset(q.get("scope", "").split())
        if not requested or not requested <= reg.SCOPES.keys():
            raise OAuthError("invalid_scope", "unknown or empty scope")
        return client, requested, audience

    def issue_code(self, q: dict[str, str], user: str, granted: frozenset[str]) -> str:
        client, requested, audience = self.validate_authorize(q)
        if user not in self.users:
            raise OAuthError("access_denied", "unknown user")
        # Consent can only narrow: what was requested, ticked, and the user is entitled to.
        scopes = requested & granted & frozenset(self.entitlements(user))
        if not scopes:
            raise OAuthError("access_denied", "no scopes granted")
        code = secrets.token_urlsafe(24)
        self.codes[code] = _Code(client.client_id, q["redirect_uri"], user, scopes, audience,
                                 q["code_challenge"], self.clock() + reg.CODE_TTL)
        self._event("consent", user=user, client=client.client_id, scopes=sorted(scopes),
                    dropped=sorted(requested - scopes))
        return code

    # --- token endpoint -------------------------------------------------------------------------
    async def token(self, form: dict[str, str], basic: tuple[str, str] | None) -> dict:
        cid, secret = basic or (form.get("client_id"), form.get("client_secret"))
        client = self._client(cid, secret)
        grant = form.get("grant_type", "")
        if grant not in client.grant_types:
            raise OAuthError("unauthorized_client", f"{grant} not allowed for {client.client_id}")
        if grant == reg.AUTH_CODE:
            return self._grant_code(client, form)
        if grant == reg.REFRESH:
            return self._grant_refresh(client, form)
        if grant == reg.TOKEN_EXCHANGE:
            return await self._grant_exchange(client, form)
        if grant == reg.CLIENT_CREDENTIALS:
            return self._grant_cc(client, form)
        raise OAuthError("unsupported_grant_type", grant)

    def _grant_code(self, client: reg.Client, form: dict[str, str]) -> dict:
        code = self.codes.get(form.get("code", ""))
        if code is None or code.client_id != client.client_id:
            raise OAuthError("invalid_grant", "unknown code")
        if code.used:  # RFC 6749 4.1.2: a replayed code revokes what it issued
            if code.family:
                self.revoke_family(code.family, "authorization code replayed")
            raise OAuthError("invalid_grant", "code already used")
        code.used = True
        if self.clock() > code.expires:
            raise OAuthError("invalid_grant", "code expired")
        if form.get("redirect_uri") != code.redirect_uri:
            raise OAuthError("invalid_grant", "redirect_uri mismatch")
        verifier = form.get("code_verifier", "")
        if not hmac.compare_digest(pkce_s256(verifier), code.challenge):
            raise OAuthError("invalid_grant", "PKCE verification failed")
        code.family = secrets.token_hex(8)
        out = self.mint(sub=code.user, aud=code.audience, client_id=client.client_id,
                        scopes=code.scopes, ttl=reg.ACCESS_TOKEN_TTL)
        out["refresh_token"] = self._new_refresh(code.family, code, client.client_id)
        return out

    def _grant_refresh(self, client: reg.Client, form: dict[str, str]) -> dict:
        rec = self.refresh.get(_h(form.get("refresh_token", "")))
        if rec is None or rec.client_id != client.client_id:
            raise OAuthError("invalid_grant", "unknown refresh token")
        if rec.family in self.revoked_families:
            raise OAuthError("invalid_grant", "refresh token revoked")
        if rec.used:  # reuse => likely stolen; kill the family for attacker and victim alike
            self.revoke_family(rec.family, "refresh token reuse")
            raise OAuthError("invalid_grant", "refresh token reuse detected")
        if self.clock() > rec.expires:
            raise OAuthError("invalid_grant", "refresh token expired")
        rec.used = True
        scopes = rec.scopes
        if form.get("scope"):
            asked = frozenset(form["scope"].split())
            if not asked <= rec.scopes:
                raise OAuthError("invalid_scope", "refresh cannot widen scope")
            scopes = asked
        out = self.mint(sub=rec.user, aud=rec.audience, client_id=client.client_id,
                        scopes=scopes, ttl=reg.ACCESS_TOKEN_TTL)
        out["refresh_token"] = self._new_refresh(rec.family, rec, client.client_id)
        return out

    async def _grant_exchange(self, client: reg.Client, form: dict[str, str]) -> dict:
        if form.get("subject_token_type") != reg.ACCESS_TOKEN_TYPE:
            raise OAuthError("invalid_request", "subject_token_type must be an access token")
        if form.get("actor_token"):
            raise OAuthError("invalid_request", "actor_token not supported; the client is the "
                                                "actor")
        audience = form.get("audience", "")
        allowed = client.exchange.get(audience)
        if allowed is None:
            raise OAuthError("invalid_target", f"{client.client_id} may not call {audience!r}")
        verifier = TokenVerifier(self.issuer, client.client_id, StaticJWKS(self.keys.jwks()),
                                 is_revoked=self.revoked_jti.__contains__)
        try:
            # The subject token must have been issued *to this client* (aud == client_id):
            # an agent cannot exchange a token it merely saw in transit for another service.
            subject = await verifier.decode(form.get("subject_token", ""))
        except AuthError as e:
            raise OAuthError("invalid_grant", f"subject token rejected: {e}") from e
        chain = actors_of(subject)
        if len(chain) + 1 > reg.MAX_DELEGATION_DEPTH:
            raise OAuthError("invalid_grant", "delegation chain too long")
        held = frozenset(subject.get("scope", "").split())
        asked = frozenset(form["scope"].split()) if form.get("scope") else held & allowed
        if not asked <= held:
            raise OAuthError("invalid_scope", "token exchange cannot widen scope: "
                             + " ".join(sorted(asked - held)))
        scopes = asked & allowed
        if not scopes:
            raise OAuthError("invalid_scope", "no scope left after narrowing")
        act: dict = {"sub": client.client_id}
        if subject.get("act"):
            act["act"] = subject["act"]
        out = self.mint(sub=subject["sub"], aud=audience, client_id=client.client_id,
                        scopes=scopes, ttl=reg.EXCHANGED_TOKEN_TTL, act=act,
                        max_exp=subject["exp"])  # never outlive the token it came from
        out["issued_token_type"] = reg.ACCESS_TOKEN_TYPE
        self._event("token_exchange", user=subject["sub"], actor=client.client_id,
                    audience=audience, scopes=sorted(scopes), dropped=sorted(held - scopes),
                    chain=[client.client_id, *chain])
        return out

    def _grant_cc(self, client: reg.Client, form: dict[str, str]) -> dict:
        audience = form.get("audience") or form.get("resource") or ""
        if audience not in client.audiences:
            raise OAuthError("invalid_target", "audience not allowed")
        asked = frozenset(form["scope"].split()) if form.get("scope") else client.cc_scopes
        if not asked <= client.cc_scopes:
            raise OAuthError("invalid_scope", "scope not allowed for client")
        return self.mint(sub=client.client_id, aud=audience, client_id=client.client_id,
                         scopes=asked, ttl=reg.ACCESS_TOKEN_TTL)

    # --- revocation / introspection --------------------------------------------------------------
    async def revoke(self, token: str) -> None:
        rec = self.refresh.get(_h(token))
        if rec is not None:
            self.revoke_family(rec.family, "revoked by client")
            return
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
            self.revoked_jti.add(claims["jti"])
            self._event("access_token_revoked", jti=claims["jti"])
        except Exception:  # noqa: S110 - RFC 7009: invalid tokens are not an error
            pass

    async def introspect(self, token: str) -> dict:
        try:
            aud = jwt.decode(token, options={"verify_signature": False}).get("aud", "")
            claims = await TokenVerifier(self.issuer, aud, StaticJWKS(self.keys.jwks()),
                                         is_revoked=self.revoked_jti.__contains__).decode(token)
        except Exception:
            return {"active": False}
        return {"active": True, **{k: claims[k] for k in
                                   ("sub", "aud", "scope", "client_id", "exp", "iat") if k in
                                   claims}, **({"act": claims["act"]} if "act" in claims else {})}

    def metadata(self) -> dict:
        i = self.issuer
        return {"issuer": i, "authorization_endpoint": f"{i}/authorize",
                "token_endpoint": f"{i}/token", "jwks_uri": f"{i}/jwks.json",
                "revocation_endpoint": f"{i}/revoke", "introspection_endpoint": f"{i}/introspect",
                "scopes_supported": sorted(reg.SCOPES), "response_types_supported": ["code"],
                "grant_types_supported": [reg.AUTH_CODE, reg.REFRESH, reg.TOKEN_EXCHANGE,
                                          reg.CLIENT_CREDENTIALS],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic",
                                                          "client_secret_post", "none"]}


def _basic(request: Request) -> tuple[str, str] | None:
    h = request.headers.get("authorization", "")
    if not h.lower().startswith("basic "):
        return None
    try:
        cid, _, secret = base64.b64decode(h[6:]).decode().partition(":")
    except ValueError:
        return None
    return cid, secret


def _err(e: OAuthError) -> JSONResponse:
    return JSONResponse({"error": e.error, "error_description": e.description},
                        status_code=e.status, headers={"Cache-Control": "no-store"})


CONSENT_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title>
<style>body{{font:15px system-ui;max-width:34rem;margin:3rem auto;padding:0 1rem}}
label{{display:block;margin:.4rem 0}}button{{margin-top:1rem;padding:.5rem 1rem}}
.note{{color:#666;font-size:13px}}</style></head><body>
<h1>Sign in to Lumora</h1><p class="note">Demo identity provider: pick a persona.
In production this is your company IdP (OIDC).</p>
<form method="post" action="authorize">{hidden}
<label>User <select name="user">{users}</select></label>
<h2><b>{client}</b> wants to:</h2>{scopes}
<p class="note">Untick anything you do not want to share. You can revoke access later.</p>
<button name="decision" value="allow">Allow</button>
<button name="decision" value="deny">Deny</button></form></body></html>"""


def create_auth_app(server: AuthorizationServer) -> FastAPI:
    app = FastAPI(title="workmesh authorization server")
    app.state.server = server

    @app.get("/.well-known/oauth-authorization-server")
    def metadata() -> dict:
        return server.metadata()

    @app.get("/jwks.json")
    def jwks() -> dict:
        return server.keys.jwks()

    @app.get("/authorize", response_model=None)
    def authorize_page(request: Request) -> HTMLResponse | JSONResponse:
        q = dict(request.query_params)
        try:
            client, requested, _ = server.validate_authorize(q)
        except OAuthError as e:
            return _err(e)
        hidden = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
                         for k, v in q.items())
        users = "".join(f'<option value="{html.escape(u)}">{html.escape(n)} ({u})</option>'
                        for u, n in server.users.items())
        scopes = "".join(f'<label><input type="checkbox" name="grant" value="{s}" checked> '
                         f"{html.escape(reg.SCOPES[s])}</label>" for s in sorted(requested))
        return HTMLResponse(CONSENT_PAGE.format(hidden=hidden, users=users, scopes=scopes,
                                                client=html.escape(client.client_id)))

    @app.post("/authorize", response_model=None)
    async def authorize_decision(request: Request) -> RedirectResponse | JSONResponse:
        form = await request.form()
        q = {k: str(v) for k, v in form.items() if k not in ("user", "grant", "decision")}
        try:
            server.validate_authorize(q)
        except OAuthError as e:
            return _err(e)
        sep = "&" if "?" in q["redirect_uri"] else "?"
        if form.get("decision") != "allow":
            return RedirectResponse(q["redirect_uri"] + sep + urlencode(
                {"error": "access_denied", "state": q.get("state", "")}), status_code=302)
        try:
            code = server.issue_code(q, str(form.get("user")),
                                     frozenset(str(g) for g in form.getlist("grant")))
        except OAuthError as e:
            return RedirectResponse(q["redirect_uri"] + sep + urlencode(
                {"error": e.error, "state": q.get("state", "")}), status_code=302)
        return RedirectResponse(q["redirect_uri"] + sep + urlencode(
            {"code": code, "state": q.get("state", "")}), status_code=302)

    @app.post("/token")
    async def token(request: Request) -> JSONResponse:
        form = {k: str(v) for k, v in (await request.form()).items()}
        try:
            out = await server.token(form, _basic(request))
        except OAuthError as e:
            return _err(e)
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    @app.post("/revoke")
    async def revoke(request: Request, token: str = Form("")) -> JSONResponse:
        form = await request.form()
        try:
            server._client(*(_basic(request) or (form.get("client_id"),
                                                 form.get("client_secret"))))
        except OAuthError as e:
            return _err(e)
        await server.revoke(token)
        return JSONResponse({})

    @app.post("/introspect")
    async def introspect(request: Request, token: str = Form("")) -> JSONResponse:
        form = await request.form()
        try:
            server._client(*(_basic(request) or (form.get("client_id"),
                                                 form.get("client_secret"))))
        except OAuthError as e:
            return _err(e)
        return JSONResponse(await server.introspect(token))

    return app
