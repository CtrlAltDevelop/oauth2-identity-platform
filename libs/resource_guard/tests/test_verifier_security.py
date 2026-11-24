import base64
import json
import time
from typing import Any

import pytest
from joserfc.jwk import ECKey, OctKey
from resource_guard import InvalidTokenError, TokenVerifier
from resource_guard.jwks import JwksCache
from resource_guard.testing import FakeIssuer


def verifier_for(issuer: FakeIssuer, audience: str = "orders-api") -> TokenVerifier:
    return TokenVerifier(issuer.issuer, audience, JwksCache(issuer.fetch))


async def test_valid_token_becomes_a_principal(issuer: FakeIssuer) -> None:
    principal = await verifier_for(issuer).verify(issuer.mint(scope="orders:read orders:write"))

    assert principal.sub == principal.client_id == "svc"
    assert principal.scopes == {"orders:read", "orders:write"}
    assert principal.is_machine


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda i: i.mint() + "x", id="tampered-signature"),
        pytest.param(lambda i: i.mint(audience="users-api"), id="wrong-aud"),
        pytest.param(lambda i: i.mint(iss="http://evil.example"), id="wrong-iss"),
        pytest.param(lambda i: i.mint(exp=int(time.time()) - 300), id="expired"),
        pytest.param(lambda i: i.mint(nbf=int(time.time()) + 3600), id="not-yet-valid"),
        pytest.param(lambda i: i.mint(header={"typ": "JWT"}), id="id-token-typ"),
        pytest.param(lambda i: i.mint(header={"typ": None}), id="missing-typ"),
        pytest.param(lambda i: i.mint(header={"kid": None}), id="missing-kid"),
        pytest.param(lambda i: i.mint(header={"kid": "unknown"}), id="unknown-kid"),
        pytest.param(lambda i: i.mint(header={"jku": "http://evil.example/jwks"}), id="jku-header"),
        pytest.param(lambda i: i.mint(header={"jwk": {"kty": "oct"}}), id="embedded-jwk"),
        pytest.param(lambda i: i.mint(jti=None), id="missing-jti"),
        pytest.param(lambda i: i.mint(sub=None), id="missing-sub"),
        pytest.param(lambda i: i.mint(client_id=None), id="missing-client-id"),
        pytest.param(lambda i: i.mint(iat=None), id="missing-iat"),
        pytest.param(
            lambda i: i.mint(aud=None) if False else i.mint(audience=None), id="missing-aud"
        ),
        pytest.param(lambda i: "not-a-jwt", id="garbage"),
        pytest.param(lambda i: "", id="empty"),
    ],
)
async def test_invalid_tokens_are_rejected(issuer: FakeIssuer, mutate: Any) -> None:
    with pytest.raises(InvalidTokenError):
        await verifier_for(issuer).verify(mutate(issuer))


async def test_alg_none_is_rejected(issuer: FakeIssuer) -> None:
    good = issuer.mint()
    _, payload, _ = good.split(".")
    header = _b64({"alg": "none", "typ": "at+jwt", "kid": issuer.kid})

    with pytest.raises(InvalidTokenError):
        await verifier_for(issuer).verify(f"{header}.{payload}.")


async def test_hs256_signed_with_the_public_key_is_rejected(issuer: FakeIssuer) -> None:
    public_json = json.dumps(issuer.jwks()["keys"][0]).encode()
    token = issuer.mint(header={"alg": "HS256"}, key=OctKey.import_key(public_json))

    with pytest.raises(InvalidTokenError):
        await verifier_for(issuer).verify(token)


async def test_token_signed_by_another_key_is_rejected(issuer: FakeIssuer) -> None:
    attacker = ECKey.generate_key("P-256", parameters={"kid": issuer.kid})

    with pytest.raises(InvalidTokenError):
        await verifier_for(issuer).verify(issuer.mint(key=attacker))


async def test_small_clock_skew_is_tolerated(issuer: FakeIssuer) -> None:
    token = issuer.mint(exp=int(time.time()) - 10)

    assert (await verifier_for(issuer).verify(token)).sub == "svc"


async def test_audience_list_containing_this_service_is_accepted(issuer: FakeIssuer) -> None:
    token = issuer.mint(audience=["orders-api", "users-api"])  # type: ignore[arg-type]

    assert (await verifier_for(issuer).verify(token)).sub == "svc"


async def test_jwks_failure_fails_closed(issuer: FakeIssuer) -> None:
    async def broken() -> dict[str, Any]:
        raise OSError("idp down")

    verifier = TokenVerifier(issuer.issuer, "orders-api", JwksCache(broken))

    with pytest.raises(InvalidTokenError):
        await verifier.verify(issuer.mint())


@pytest.mark.parametrize(
    "claims",
    [
        {"exp": 10**30},
        {"exp": int(time.time()) + 100_000},
        {"client_id": ["x"]},
        {"sub": 123},
    ],
    ids=["absurd-exp", "lifetime-over-cap", "client-id-not-str", "sub-not-str"],
)
async def test_implausible_claims_are_rejected(issuer: FakeIssuer, claims: dict[str, Any]) -> None:
    with pytest.raises(InvalidTokenError):
        await verifier_for(issuer).verify(issuer.mint(**claims))
