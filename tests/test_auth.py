"""OAuth: PKCE, consent narrowing, refresh rotation, token exchange rules, verification."""

from __future__ import annotations

import time

import httpx
import jwt
import pytest

from tests.conftest import ALL_SCOPES
from workmesh.auth import registry as reg
from workmesh.auth.client import (
    ClientCredentialsProvider,
    ExchangeTokenProvider,
    TokenError,
    authorization_code_login,
    pkce_pair,
)
from workmesh.auth.keys import StaticJWKS
from workmesh.auth.server import AuthorizationServer, create_auth_app
from workmesh.auth.verify import AuthError, TokenVerifier
from workmesh.tenant.security import TenantData
from workmesh.transport import MeshTransport

ISS = "http://auth.mesh"
SECRETS = {c: f"secret-{c}" for c in ("concierge-agent", "hr-agent", "expense-agent",
                                      "payroll-sync")}
pytestmark = pytest.mark.anyio


@pytest.fixture
def env(dataset):
    data = TenantData(dataset)
    srv = AuthorizationServer(ISS, reg.default_clients(SECRETS),
                              {w: data.display_name(w) for w in data.workers}, data.entitlements)
    http = httpx.AsyncClient(transport=MeshTransport({"auth.mesh": create_auth_app(srv)}))
    return srv, http, dataset["personas"]


def verifier(srv, aud) -> TokenVerifier:
    return TokenVerifier(ISS, aud, StaticJWKS(srv.keys.jwks()),
                         is_revoked=srv.revoked_jti.__contains__)


async def login(http, user, scopes=ALL_SCOPES, **kw) -> dict:
    return await authorization_code_login(http, ISS, user=user, scopes=scopes, **kw)


def exchange(http, client, subject, audience, scopes=None) -> ExchangeTokenProvider:
    return ExchangeTokenProvider(http, f"{ISS}/token", client, SECRETS[client], subject,
                                 audience, scopes)


async def test_pkce_login_issues_audience_bound_token(env) -> None:
    srv, http, per = env
    tok = await login(http, per["manager"])
    p = await verifier(srv, reg.CONCIERGE).verify(tok["access_token"])
    assert p.sub == per["manager"] and p.scopes == frozenset(ALL_SCOPES) and not p.delegated
    with pytest.raises(AuthError):  # same token, wrong audience
        await verifier(srv, reg.TENANT).verify(tok["access_token"])


async def test_consent_drops_scopes_the_user_is_not_entitled_to(env) -> None:
    srv, http, per = env
    tok = await login(http, per["employee"])  # an IC: no approve, no comp
    assert set(tok["scope"].split()) == {"hr.directory.read", "timeoff.read", "expenses.read"}
    assert srv.events[-1]["dropped"] == ["expenses.approve", "hr.comp.read"]


async def test_user_can_untick_scopes_at_consent(env) -> None:
    _, http, per = env
    tok = await login(http, per["manager"], untick=["expenses.approve"])
    assert "expenses.approve" not in tok["scope"].split()


async def _code(http, user="E10001", **overrides) -> tuple[str, str, dict]:
    verifier_, challenge = pkce_pair()
    q = {"response_type": "code", "client_id": "testdrive-app",
         "redirect_uri": "http://127.0.0.1:8765/callback", "scope": "hr.directory.read",
         "state": "s", "code_challenge": challenge, "code_challenge_method": "S256",
         "resource": reg.CONCIERGE, **overrides}
    r = await http.post(f"{ISS}/authorize", data={**q, "user": user, "decision": "allow",
                                                  "grant": ["hr.directory.read"]})
    loc = r.headers.get("location", "")
    code = httpx.URL(loc).params.get("code", "") if loc else ""
    return code, verifier_, q


async def _redeem(http, code, verifier_, **overrides) -> httpx.Response:
    return await http.post(f"{ISS}/token", data={
        "grant_type": reg.AUTH_CODE, "code": code, "client_id": "testdrive-app",
        "redirect_uri": "http://127.0.0.1:8765/callback", "code_verifier": verifier_,
        **overrides})


async def test_wrong_pkce_verifier_is_rejected(env) -> None:
    _, http, _ = env
    code, _, _ = await _code(http)
    r = await _redeem(http, code, "not-the-verifier")
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


async def test_code_replay_fails_and_revokes_the_family(env) -> None:
    _srv, http, _ = env
    code, v, _ = await _code(http)
    first = await _redeem(http, code, v)
    assert first.status_code == 200
    replay = await _redeem(http, code, v)
    assert replay.json()["error"] == "invalid_grant"
    r = await http.post(f"{ISS}/token", data={"grant_type": reg.REFRESH, "client_id":
                                              "testdrive-app",
                                              "refresh_token": first.json()["refresh_token"]})
    assert r.json()["error"] == "invalid_grant"  # family revoked by the replay


@pytest.mark.parametrize("override,error", [
    ({"redirect_uri": "http://evil.example/cb"}, "invalid_request"),
    ({"code_challenge_method": "plain"}, "invalid_request"),
    ({"resource": reg.TENANT}, "invalid_target"),
    ({"scope": "admin.everything"}, "invalid_scope"),
])
async def test_authorize_request_validation(env, override, error) -> None:
    _, http, _ = env
    _, _, q = await _code(http)
    r = await http.get(f"{ISS}/authorize", params={**q, **override})
    assert r.status_code == 400 and r.json()["error"] == error


async def test_refresh_rotation_and_reuse_detection(env) -> None:
    srv, http, per = env
    tok = await login(http, per["manager"])
    form = {"grant_type": reg.REFRESH, "client_id": "testdrive-app"}
    r1 = await http.post(f"{ISS}/token", data={**form, "refresh_token": tok["refresh_token"]})
    assert r1.status_code == 200 and r1.json()["refresh_token"] != tok["refresh_token"]
    # The old one is replayed (stolen?): rejected, and the new one dies with it.
    r2 = await http.post(f"{ISS}/token", data={**form, "refresh_token": tok["refresh_token"]})
    assert r2.json()["error"] == "invalid_grant"
    r3 = await http.post(f"{ISS}/token", data={**form,
                                               "refresh_token": r1.json()["refresh_token"]})
    assert r3.json()["error"] == "invalid_grant"
    assert any(e["event"] == "refresh_family_revoked" for e in srv.events)


async def test_exchange_narrows_and_records_the_actor_chain(env) -> None:
    srv, http, per = env
    user = (await login(http, per["manager"]))["access_token"]
    to_hr = exchange(http, "concierge-agent", user, reg.HR_AGENT)
    hr_tok = await to_hr.token()
    assert set(to_hr.scope.split()) == {"hr.directory.read", "hr.comp.read", "timeoff.read"}
    to_tenant = exchange(http, "hr-agent", hr_tok, reg.TENANT, ["timeoff.read"])
    p = await verifier(srv, reg.TENANT).verify(await to_tenant.token())
    assert p.sub == per["manager"]
    assert p.actors == ("hr-agent", "concierge-agent")
    assert p.scopes == {"timeoff.read"}
    assert p.chain() == f"{per['manager']} via concierge-agent -> hr-agent"


async def test_exchange_cannot_widen_scope(env) -> None:
    _, http, per = env
    user = (await login(http, per["manager"]))["access_token"]
    hr_tok = await exchange(http, "concierge-agent", user, reg.HR_AGENT,
                            ["timeoff.read"]).token()
    with pytest.raises(TokenError, match="invalid_scope"):
        await exchange(http, "hr-agent", hr_tok, reg.TENANT, ["hr.comp.read"]).token()


async def test_exchange_rejects_token_issued_to_someone_else(env) -> None:
    _, http, per = env
    user = (await login(http, per["manager"]))["access_token"]  # aud = concierge
    # The HR agent saw the user's token somewhere; it is not addressed to the HR agent.
    with pytest.raises(TokenError, match="invalid_grant"):
        await exchange(http, "hr-agent", user, reg.TENANT).token()


async def test_exchange_audience_must_be_allowed_for_the_client(env) -> None:
    _, http, per = env
    user = (await login(http, per["manager"]))["access_token"]
    with pytest.raises(TokenError, match="invalid_target"):  # concierge may not go to tenant
        await exchange(http, "concierge-agent", user, reg.TENANT).token()


async def test_delegation_depth_is_bounded(env) -> None:
    srv, http, per = env
    deep = srv.mint(sub=per["manager"], aud="hr-agent", client_id="x",
                    scopes=frozenset({"timeoff.read"}), ttl=60,
                    act={"sub": "a", "act": {"sub": "b"}})["access_token"]
    with pytest.raises(TokenError, match="delegation chain too long"):
        await exchange(http, "hr-agent", deep, reg.TENANT).token()


async def test_exchanged_token_never_outlives_its_subject(env) -> None:
    srv, http, per = env
    short = srv.mint(sub=per["manager"], aud=reg.CONCIERGE, client_id="testdrive-app",
                     scopes=frozenset({"timeoff.read"}), ttl=20)["access_token"]
    p = exchange(http, "concierge-agent", short, reg.HR_AGENT)
    tok = await p.token()
    assert jwt.decode(tok, options={"verify_signature": False})["exp"] <= \
        jwt.decode(short, options={"verify_signature": False})["exp"]


async def test_client_credentials_and_bad_secret(env) -> None:
    srv, http, _ = env
    cc = ClientCredentialsProvider(http, f"{ISS}/token", "payroll-sync", SECRETS["payroll-sync"],
                                   reg.TENANT)
    p = await verifier(srv, reg.TENANT).verify(await cc.token())
    assert p.is_service and p.scopes == {"hr.directory.read"}
    bad = ClientCredentialsProvider(http, f"{ISS}/token", "payroll-sync", "wrong", reg.TENANT)
    with pytest.raises(TokenError, match="invalid_client"):
        await bad.token()


async def test_revoked_access_token_fails_verification(env) -> None:
    srv, http, per = env
    tok = (await login(http, per["manager"]))["access_token"]
    r = await http.post(f"{ISS}/revoke", data={"token": tok, "client_id": "testdrive-app"})
    assert r.status_code == 200
    with pytest.raises(AuthError, match="revoked"):
        await verifier(srv, reg.CONCIERGE).verify(tok)
    intro = await http.post(f"{ISS}/introspect", data={"token": tok}, auth=(
        "hr-agent", SECRETS["hr-agent"]))
    assert intro.json() == {"active": False}


async def test_verifier_rejects_wrong_typ_alg_and_expiry(env) -> None:
    srv, _, per = env
    v = verifier(srv, reg.CONCIERGE)
    now = int(time.time())
    claims = {"iss": ISS, "aud": reg.CONCIERGE, "sub": per["manager"], "iat": now,
              "exp": now + 60, "jti": "j", "scope": "timeoff.read"}
    with pytest.raises(AuthError, match="not an access token"):  # e.g. a push-notice JWT
        await v.verify(srv.keys.sign(claims, typ="a2a-push+jwt"))
    with pytest.raises(AuthError, match="unsupported alg"):  # HS256 key-confusion attempt
        await v.verify(jwt.encode(claims, "public-key-pasted-in-as-an-hmac-secret!",
                                  algorithm="HS256", headers={"typ": "at+jwt"}))
    with pytest.raises(AuthError, match="expired"):
        await v.verify(srv.keys.sign({**claims, "exp": now - 100}, typ="at+jwt"))
