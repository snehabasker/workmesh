"""Resource-server side of OAuth: verify an access token and turn it into a Principal.

Every service in the mesh (tenant, HR agent, expense agent, concierge) verifies tokens the same
way: RS256 only (no `alg` confusion), `typ: at+jwt` (RFC 9068, so an ID token or a push-notice
JWT is never accepted as an access token), issuer, *its own* audience, expiry. A token minted for
the HR agent is useless at the tenant, which is what makes token exchange meaningful.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

import jwt

from workmesh.auth.keys import ALG, JWKSSource

ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105 - a media type


class AuthError(Exception):
    """401: no valid token."""

    def __init__(self, message: str, error: str = "invalid_token") -> None:
        super().__init__(message)
        self.error = error


class ScopeError(Exception):
    """403: valid token, missing scope."""

    def __init__(self, missing: set[str]) -> None:
        super().__init__("missing scope: " + " ".join(sorted(missing)))
        self.missing = missing


@dataclass(frozen=True)
class Principal:
    sub: str  # the human (or service client) the request is ultimately for
    client_id: str  # the client that presented this token
    scopes: frozenset[str]
    actors: tuple[str, ...] = ()  # delegation chain, nearest actor first
    token: str = field(default="", repr=False, compare=False)
    exp: int = 0
    jti: str = ""

    @property
    def delegated(self) -> bool:
        return bool(self.actors)

    @property
    def is_service(self) -> bool:
        return self.sub == self.client_id and not self.actors

    def require(self, *scopes: str) -> None:
        missing = set(scopes) - self.scopes
        if missing:
            raise ScopeError(missing)

    def chain(self) -> str:
        """Human-readable 'user via a -> b' for audit lines."""
        return self.sub + ("" if not self.actors else
                           " via " + " -> ".join(reversed(self.actors)))


def actors_of(claims: dict) -> tuple[str, ...]:
    out, act = [], claims.get("act")
    while isinstance(act, dict):
        out.append(act["sub"])
        act = act.get("act")
    return tuple(out)


class TokenVerifier:
    def __init__(self, issuer: str, audience: str, jwks: JWKSSource, *,
                 leeway: int = 10, is_revoked: Callable[[str], bool] | None = None) -> None:
        self.issuer, self.audience, self.jwks = issuer, audience, jwks
        self.leeway, self.is_revoked = leeway, is_revoked

    async def decode(self, token: str, audience: str | None = None) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise AuthError(f"malformed token: {e}") from e
        if header.get("alg") != ALG:
            raise AuthError("unsupported alg")
        if header.get("typ") != ACCESS_TOKEN_TYP:
            raise AuthError("not an access token")
        try:
            key = await self.jwks.key(header.get("kid", ""))
            claims = jwt.decode(token, key, algorithms=[ALG], issuer=self.issuer,
                                audience=audience or self.audience, leeway=self.leeway,
                                options={"require": ["exp", "iat", "sub", "aud", "jti"]})
        except jwt.ExpiredSignatureError as e:
            raise AuthError("token expired") from e
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {e}") from e
        if self.is_revoked and self.is_revoked(claims["jti"]):
            raise AuthError("token revoked")
        return claims

    async def verify(self, token: str) -> Principal:
        claims = await self.decode(token)
        return Principal(sub=claims["sub"], client_id=claims.get("client_id", ""),
                         scopes=frozenset(claims.get("scope", "").split()),
                         actors=actors_of(claims), token=token, exp=claims["exp"],
                         jti=claims["jti"])

    async def from_header(self, authorization: str | None) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthError("bearer token required", error="invalid_request")
        return await self.verify(authorization[7:].strip())
