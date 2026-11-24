"""Sign-in through an upstream OpenID provider (spec §30 E6): code flow + PKCE + nonce.

What protects the IdP here: the `state` is bound to the browser by a cookie, the id_token is
verified (signature, issuer, audience, nonce, expiry), the upstream must vouch for the e-mail,
and an upstream identity is NEVER linked to an existing local account by e-mail alone (that is
the classic account takeover). Linking happens only from inside a signed-in account.
"""

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, cast
from urllib.parse import urlencode

import httpx
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization

from idp.infra.challenges import ChallengeStore

STATE_TTL = 600
HTTP_TIMEOUT = 5.0
ALGS = ["ES256", "RS256"]
DISCOVERY_TTL = 3600


class FederationError(Exception):
    """The upstream response is not acceptable. The reason is for logs, not for the visitor."""


@dataclass(frozen=True)
class UpstreamConfig:
    issuer: str
    client_id: str
    client_secret: str
    name: str

    @property
    def enabled(self) -> bool:
        return bool(self.issuer and self.client_id)


@dataclass(frozen=True)
class FederatedLogin:
    subject: str
    email: str
    name: str
    link_user: str | None
    account: bool


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FederationService:
    def __init__(
        self,
        config: UpstreamConfig,
        challenges: ChallengeStore,
        redirect_uri: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg, self._challenges, self._redirect = config, challenges, redirect_uri
        self._transport = transport
        self._doc: tuple[float, dict[str, Any]] | None = None

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=HTTP_TIMEOUT, transport=self._transport)

    async def _discovery(self) -> dict[str, Any]:
        if self._doc and time.monotonic() - self._doc[0] < DISCOVERY_TTL:
            return self._doc[1]
        async with self._client() as http:
            response = await http.get(f"{self._cfg.issuer}/.well-known/openid-configuration")
            response.raise_for_status()
        doc = dict(response.json())
        if doc.get("issuer") != self._cfg.issuer:  # OIDC Discovery §4.3: must match exactly
            raise FederationError("issuer mismatch in discovery")
        self._doc = (time.monotonic(), doc)
        return doc

    async def start(self, link_user: str | None, account: bool) -> tuple[str, str]:
        doc = await self._discovery()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        record = {"nonce": nonce, "verifier": verifier, "link": link_user, "account": account}
        await self._challenges.put(f"fed:{state}", json.dumps(record).encode(), STATE_TTL)
        query = urlencode(
            {
                "response_type": "code", "client_id": self._cfg.client_id,
                "redirect_uri": self._redirect, "scope": "openid email profile",
                "state": state, "nonce": nonce,
                "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
                "code_challenge_method": "S256",
            }
        )  # fmt: skip
        return f"{doc['authorization_endpoint']}?{query}", state

    async def finish(self, state: str, code: str) -> FederatedLogin:
        raw = await self._challenges.pop(f"fed:{state}")  # single use
        if raw is None:
            raise FederationError("unknown or expired state")
        record = json.loads(raw)
        doc = await self._discovery()
        async with self._client() as http:
            token = await http.post(
                doc["token_endpoint"],
                auth=(self._cfg.client_id, self._cfg.client_secret),
                data={"grant_type": "authorization_code", "code": code,
                      "redirect_uri": self._redirect, "code_verifier": record["verifier"]},
            )  # fmt: skip
            if token.status_code != 200:  # noqa: PLR2004
                raise FederationError("upstream refused the code")
            jwks = await http.get(doc["jwks_uri"])
            jwks.raise_for_status()
        claims = self._verify(token.json().get("id_token", ""), jwks.json(), record["nonce"])
        email, verified = claims.get("email"), claims.get("email_verified")
        if not isinstance(email, str) or verified is not True:
            raise FederationError("upstream did not verify the e-mail")
        return FederatedLogin(
            str(claims["sub"]), email.lower(), str(claims.get("name") or ""),
            record["link"], bool(record["account"]),
        )  # fmt: skip

    def _verify(self, id_token: str, jwks: dict[str, Any], nonce: str) -> dict[str, Any]:
        try:
            decoded = jwt.decode(
                id_token, KeySet.import_key_set(cast(KeySetSerialization, jwks)), algorithms=ALGS
            )
            jwt.JWTClaimsRegistry(
                leeway=30,
                iss={"essential": True, "value": self._cfg.issuer},
                aud={"essential": True, "value": self._cfg.client_id},
                sub={"essential": True},
                exp={"essential": True},
                nonce={"essential": True, "value": nonce},
            ).validate(decoded.claims)
        except (JoseError, ValueError, KeyError) as exc:
            raise FederationError("id_token rejected") from exc
        return dict(decoded.claims)
