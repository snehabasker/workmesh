"""RSA signing keys and JWKS: used by the authorization server (access tokens) and by agents
(signing push notifications so a webhook receiver can verify who sent them)."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ALG = "RS256"


@dataclass
class KeyPair:
    private_key: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048))

    @property
    def public_jwk(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.private_key.public_key()))
        # RFC 7638 thumbprint as kid: stable for the key, no registry needed.
        canon = json.dumps({k: jwk[k] for k in ("e", "kty", "n")}, separators=(",", ":"),
                           sort_keys=True)
        kid = base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).rstrip(b"=")
        return {**jwk, "kid": kid.decode(), "use": "sig", "alg": ALG}

    @property
    def kid(self) -> str:
        return self.public_jwk["kid"]

    def jwks(self) -> dict[str, list[dict]]:
        return {"keys": [self.public_jwk]}

    def sign(self, claims: dict[str, Any], typ: str = "JWT") -> str:
        return jwt.encode(claims, self.private_key, algorithm=ALG,
                          headers={"kid": self.kid, "typ": typ})


class JWKSSource:
    """Where a verifier gets public keys from."""

    async def key(self, kid: str) -> Any:  # pragma: no cover - interface
        raise NotImplementedError


class StaticJWKS(JWKSSource):
    def __init__(self, jwks: dict) -> None:
        self._keys = {k["kid"]: RSAAlgorithm.from_jwk(json.dumps(k)) for k in jwks["keys"]}

    async def key(self, kid: str) -> Any:
        if kid not in self._keys:
            raise jwt.InvalidKeyError(f"unknown key id {kid!r}")
        return self._keys[kid]


class RemoteJWKS(JWKSSource):
    """Fetches the issuer's JWKS over HTTP; refetches (rate-limited) on an unknown kid, which
    is how key rotation reaches resource servers without a restart."""

    def __init__(self, url: str, http: httpx.AsyncClient, min_refresh_s: float = 30) -> None:
        self.url, self.http, self.min_refresh_s = url, http, min_refresh_s
        self._static: StaticJWKS | None = None
        self._fetched_at = 0.0

    async def _refresh(self) -> None:
        r = await self.http.get(self.url)
        r.raise_for_status()
        self._static, self._fetched_at = StaticJWKS(r.json()), time.monotonic()

    async def key(self, kid: str) -> Any:
        if self._static is None:
            await self._refresh()
        try:
            return await self._static.key(kid)  # type: ignore[union-attr]
        except jwt.InvalidKeyError:
            if time.monotonic() - self._fetched_at < self.min_refresh_s:
                raise
            await self._refresh()
            return await self._static.key(kid)  # type: ignore[union-attr]


def new_jti() -> str:
    return uuid.uuid4().hex
