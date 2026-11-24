"""OAuth 2.0 Token Exchange (RFC 8693) for service-to-service delegation (spec §10.5).

The caller (a resource server acting on behalf of a user) trades the user's token for one
aimed at another API. What it may ask for is decided by `exchange_policies`, the new token
is short-lived, and `act` records who is acting (nested when delegation is chained).
"""

import secrets
import time
from typing import Any

import structlog

from idp.domain.entities import Client
from idp.domain.errors import InvalidGrant, InvalidRequest, InvalidScope, UnauthorizedClient
from idp.infra.db.repos_flows import ExchangePolicyRepository
from idp.infra.db.repositories import ResourceRepository
from idp.infra.denylist import Denylist, client_key, jti_key, sid_key
from idp.infra.metrics import TOKENS_ISSUED
from idp.services.audit import AuditService
from idp.services.keys import KeyService
from idp.services.revocation import AccessTokenDecoder, serves_audience
from idp.services.token import JTI_BYTES, TokenResponse

log = structlog.get_logger()
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105  # nosec B105
EXCHANGE_TTL = 120  # seconds: a delegated token is for one hop, not for keeping
MAX_CHAIN_DEPTH = 3
CARRIED_CLAIMS = ("sub_type", "sid", "auth_time", "acr", "amr", "roles")


def _chain_depth(act: Any) -> int:
    depth = 0
    while isinstance(act, dict) and depth <= MAX_CHAIN_DEPTH:
        depth += 1
        act = act.get("act")
    return depth


class ExchangeService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        policies: ExchangePolicyRepository,
        resources: ResourceRepository,
        decoder: AccessTokenDecoder,
        denylist: Denylist,
        keys: KeyService,
        audit: AuditService,
        issuer: str,
    ) -> None:
        self._policies, self._resources, self._decoder = policies, resources, decoder
        self._denylist, self._keys, self._audit, self._issuer = denylist, keys, audit, issuer

    async def exchange(  # noqa: PLR0913 - the parameters RFC 8693 §2.1 names
        self,
        client: Client,
        form: dict[str, str],
        jkt: str | None = None,
        x5t: str | None = None,
    ) -> TokenResponse:
        if client.is_public:
            raise UnauthorizedClient("Public clients may not exchange tokens")
        subject = await self._subject(client, form)
        audience = form.get("audience") or form.get("resource")
        if not audience:
            raise InvalidRequest("audience is required")
        policy = await self._policies.find(client.client_id, audience)
        resource = await self._resources.get_by_identifier(audience)
        if policy is None or resource is None:
            raise UnauthorizedClient(
                "Client may not exchange for this audience", reason="no_exchange_policy"
            )
        held = frozenset(str(subject.get("scope", "")).split())
        if not policy.requires_subject_scopes <= held:
            raise InvalidGrant("Invalid subject token", reason="subject_scope_insufficient")
        scopes = self._scopes(policy.allowed_scopes & resource.scopes, form.get("scope"))
        act: dict[str, Any] = {"sub": client.client_id}
        if "act" in subject:
            act["act"] = subject["act"]  # keep the whole delegation chain (RFC 8693 §4.1)
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject["sub"],
            "aud": resource.identifier,
            "client_id": client.client_id,
            "scope": " ".join(scopes),
            "iat": now,
            "nbf": now,
            "exp": now + min(EXCHANGE_TTL, resource.access_token_ttl or EXCHANGE_TTL),
            "jti": secrets.token_urlsafe(JTI_BYTES),
            "act": act,
            **{k: subject[k] for k in CARRIED_CLAIMS if k in subject},
        }
        bound = jkt or (subject.get("cnf") or {}).get("jkt")  # never launder a bound token
        cnf: dict[str, str] = {}
        if bound:
            cnf["jkt"] = bound
        if x5t:
            cnf["x5t#S256"] = x5t
        if cnf:
            claims["cnf"] = cnf
        token = await self._keys.sign_access_token(claims)
        await self._audit.record(
            "token.exchanged",
            ("client", client.client_id),
            target=("user", str(subject["sub"])),
            client_id=client.client_id,
            session_id=subject.get("sid"),
            details={"audience": audience, "scope": claims["scope"], "from_jti": subject["jti"]},
        )
        TOKENS_ISSUED.labels("token_exchange").inc()
        log.info("token.exchanged", actor=client.client_id, aud=audience, scope=claims["scope"])
        return TokenResponse(
            token,
            claims["exp"] - claims["iat"],
            claims["scope"],
            token_type="DPoP" if bound else "Bearer",  # noqa: S105  # nosec B105
            issued_token_type=ACCESS_TOKEN_TYPE,
        )

    async def _subject(self, client: Client, form: dict[str, str]) -> dict[str, Any]:
        token = form.get("subject_token")
        if not token:
            raise InvalidRequest("subject_token is required")
        if form.get("subject_token_type") != ACCESS_TOKEN_TYPE:
            raise InvalidRequest("subject_token_type must be an access token")
        claims = await self._decoder.decode(token)
        if claims is None:
            raise InvalidGrant("Invalid subject token", reason="subject_token_invalid")
        denied = await self._denylist.is_denied(jti_key(str(claims["jti"]))) or (
            bool(claims.get("sid")) and await self._denylist.is_denied(sid_key(str(claims["sid"])))
        )
        denied = denied or await self._denylist.is_denied(client_key(str(claims["client_id"])))
        if denied or not await serves_audience(client, claims, self._resources):
            raise InvalidGrant("Invalid subject token", reason="subject_token_not_usable")
        if _chain_depth(claims.get("act")) >= MAX_CHAIN_DEPTH:
            raise InvalidGrant("Delegation chain too long", reason="chain_too_deep")
        return claims

    @staticmethod
    def _scopes(allowed: frozenset[str], requested: str | None) -> list[str]:
        wanted = set(requested.split()) if requested and requested.strip() else set(allowed)
        if not wanted or not wanted <= allowed:
            raise InvalidScope("Requested scope is not permitted by the exchange policy")
        return sorted(wanted)
