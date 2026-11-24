"""Client authentication at the token endpoint (RFC 6749 §2.3, RFC 7523 private_key_jwt)."""

import base64
import binascii
import hmac
import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast
from urllib.parse import unquote_plus

from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization

from idp.domain.entities import AUTH_BASIC, AUTH_NONE, AUTH_PRIVATE_KEY_JWT, AUTH_TLS, Client
from idp.domain.errors import InvalidClient, InvalidRequest
from idp.infra.crypto.hashing import burn_verification_time_async, verify_secret_async
from idp.infra.db.repositories import ClientRepository
from idp.infra.replay import JtiStore

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_ALGS = ["ES256", "RS256"]
ASSERTION_MAX_LIFETIME = 60  # seconds, spec §29.3
CLOCK_SKEW = 30
_AUTH_FAILED = "Client authentication failed"
MAX_CLIENT_ID_LENGTH = 128


@dataclass(frozen=True)
class ClientCredentials:
    authorization_header: str | None = None
    assertion: str | None = None
    assertion_type: str | None = None
    client_id: str | None = None  # form `client_id`: only meaningful for public clients
    cert_thumbprint: str | None = None  # from the trusted proxy, already parsed


class ClientAuthenticator:
    def __init__(
        self, clients: ClientRepository, jti_store: JtiStore, token_endpoint_url: str, issuer: str
    ) -> None:
        self._clients = clients
        self._jti_store = jti_store
        self._audiences = [token_endpoint_url, issuer]

    async def authenticate(self, creds: ClientCredentials) -> Client:
        uses_basic = bool(creds.authorization_header)
        uses_assertion = creds.assertion is not None or creds.assertion_type is not None
        if uses_basic and uses_assertion:
            raise InvalidRequest("Use exactly one client authentication method")
        if uses_basic:
            return await self._basic(creds.authorization_header or "")
        if uses_assertion:
            return await self._assertion(creds)
        if creds.client_id and creds.cert_thumbprint:
            return await self._tls(creds.client_id, creds.cert_thumbprint)
        if creds.client_id:
            return await self._public(creds.client_id)
        raise InvalidClient(_AUTH_FAILED, headers=_challenge(), reason="no_credentials")

    async def _tls(self, client_id: str, thumbprint: str) -> Client:
        """tls_client_auth: the handshake proved the key; check it is this client's certificate."""
        client = await self._clients.get_by_client_id(client_id)
        known = client is not None and client.auth_method == AUTH_TLS
        pinned = client.mtls_thumbprints if client is not None else frozenset()
        # compare against every pin so timing does not reveal which one matched
        matched = any(hmac.compare_digest(thumbprint, pin) for pin in pinned)
        if client is None or not known or not matched:
            raise InvalidClient(_AUTH_FAILED, reason="mtls_mismatch")
        if not client.is_active:
            raise InvalidClient(_AUTH_FAILED, reason="inactive_client")
        return client

    async def _public(self, client_id: str) -> Client:
        """Public clients identify themselves only; PKCE (checked later) is their proof."""
        client = await self._clients.get_by_client_id(client_id)
        if client is None or not client.is_public or client.auth_method != AUTH_NONE:
            raise InvalidClient(_AUTH_FAILED, reason="not_a_public_client")
        if not client.is_active:
            raise InvalidClient(_AUTH_FAILED, reason="inactive_client")
        return client

    async def _basic(self, header: str) -> Client:
        client_id, secret = _parse_basic(header)
        client = await self._clients.get_by_client_id(client_id)
        if client is None:
            await burn_verification_time_async(secret)
            raise InvalidClient(_AUTH_FAILED, headers=_challenge(), reason="unknown_client")
        now = datetime.now(UTC)
        usable = [s for s in client.secrets if s.is_usable(now)]
        results = [await verify_secret_async(s.secret_hash, secret) for s in usable]
        if not usable:
            await burn_verification_time_async(secret)
        reason = _basic_failure_reason(client, any(results))
        if reason:
            raise InvalidClient(_AUTH_FAILED, headers=_challenge(), reason=reason)
        return client

    async def _assertion(self, creds: ClientCredentials) -> Client:
        if creds.assertion_type != ASSERTION_TYPE or not creds.assertion:
            raise InvalidClient(_AUTH_FAILED, reason="bad_assertion_type")
        client_id = _unverified_subject(creds.assertion)
        client = await self._clients.get_by_client_id(client_id) if client_id else None
        if client is None or client.auth_method != AUTH_PRIVATE_KEY_JWT or not client.jwks:
            raise InvalidClient(_AUTH_FAILED, reason="unknown_or_wrong_method")
        verified = _verify_assertion(creds.assertion, client, self._audiences)
        ttl = int(verified.exp - time.time()) + CLOCK_SKEW
        if not await self._jti_store.claim(f"assertion:{client.client_id}:{verified.jti}", ttl):
            raise InvalidClient(_AUTH_FAILED, reason="assertion_replay")
        if not client.is_active:
            raise InvalidClient(_AUTH_FAILED, reason="inactive_client")
        return client


def _basic_failure_reason(client: Client, secret_ok: bool) -> str | None:
    if client.auth_method != AUTH_BASIC:
        return "wrong_auth_method"
    if not secret_ok:
        return "bad_secret"
    return None if client.is_active else "inactive_client"


def presented_client_id(creds: ClientCredentials) -> str:
    """Best-effort, unverified client identifier. Only used as a rate-limit key."""
    if creds.authorization_header:
        try:
            return _parse_basic(creds.authorization_header)[0][:MAX_CLIENT_ID_LENGTH]
        except InvalidClient:
            return "-"
    if creds.assertion:
        return (_unverified_subject(creds.assertion) or "-")[:MAX_CLIENT_ID_LENGTH]
    return (creds.client_id or "-")[:MAX_CLIENT_ID_LENGTH]


def _challenge() -> dict[str, str]:
    return {"WWW-Authenticate": 'Basic realm="idp"'}


def _parse_basic(header: str) -> tuple[str, str]:
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic":
        raise InvalidClient(_AUTH_FAILED, headers=_challenge())
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode()
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise InvalidClient(_AUTH_FAILED, headers=_challenge()) from exc
    client_id, sep, secret = decoded.partition(":")
    if not sep or not client_id:
        raise InvalidClient(_AUTH_FAILED, headers=_challenge())
    return unquote_plus(client_id), unquote_plus(secret)  # RFC 6749 §2.3.1 form-encoding


def _unverified_subject(assertion: str) -> str | None:
    """Read `sub` only to pick which client's keys to verify against; trust nothing yet."""
    try:
        payload = assertion.split(".")[1]
        body = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError, binascii.Error):
        return None
    sub = body.get("sub") if isinstance(body, dict) else None
    return sub if isinstance(sub, str) else None


@dataclass(frozen=True)
class _VerifiedAssertion:
    exp: float
    jti: str


def _verify_assertion(assertion: str, client: Client, audiences: list[str]) -> _VerifiedAssertion:
    try:
        header = jws.extract_compact(assertion.encode()).protected
        if not header.get("kid") or header.get("alg") not in ASSERTION_ALGS:
            raise ValueError("assertion header")
        key_set = KeySet.import_key_set(cast(KeySetSerialization, client.jwks))
        token = jwt.decode(assertion, key_set, algorithms=ASSERTION_ALGS)
        registry = jwt.JWTClaimsRegistry(
            leeway=CLOCK_SKEW,
            iss={"essential": True, "value": client.client_id},
            sub={"essential": True, "value": client.client_id},
            aud={"essential": True, "values": audiences},
            exp={"essential": True},
            jti={"essential": True},
        )
        registry.validate(token.claims)
        if token.claims["aud"] not in audiences:  # joserfc also accepts a list containing one
            raise ValueError("aud must be exactly the token endpoint or issuer")
        exp, jti = float(token.claims["exp"]), str(token.claims["jti"])
    except (JoseError, ValueError, KeyError, TypeError) as exc:
        raise InvalidClient(_AUTH_FAILED, reason="bad_assertion") from exc
    if exp - time.time() > ASSERTION_MAX_LIFETIME + CLOCK_SKEW:
        raise InvalidClient(_AUTH_FAILED, reason="assertion_lifetime")
    return _VerifiedAssertion(exp=exp, jti=jti)
