import base64
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from idp.infra.crypto.hashing import hash_secret
from idp.infra.db import models
from joserfc import jwt
from joserfc.jwk import ECKey
from sqlalchemy import select
from support import ISSUER, Seeded, make_assertion

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CC = {"grant_type": "client_credentials", "resource": "orders-api"}


def basic(client_id: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}


def assertion_form(assertion: str, **extra: str) -> dict[str, str]:
    return {**CC, "client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion, **extra}


async def test_wrong_secret_and_unknown_client_are_indistinguishable(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    wrong = await idp.post("/token", data=CC, headers=basic("svc", "nope"))
    unknown = await idp.post("/token", data=CC, headers=basic("ghost", "nope"))

    assert wrong.status_code == unknown.status_code == 401
    assert (
        wrong.json()
        == unknown.json()
        == {
            "error": "invalid_client",
            "error_description": "Client authentication failed",
        }
    )
    assert wrong.headers["www-authenticate"].startswith("Basic")


async def test_missing_client_authentication_is_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post("/token", data=CC)

    assert response.status_code == 401 and response.json()["error"] == "invalid_client"


async def test_suspended_client_cannot_get_tokens(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    response = await idp.post("/token", data=CC, headers=basic("suspended", seeded.secret))

    assert response.status_code == 401 and response.json()["error"] == "invalid_client"


async def test_expired_and_revoked_secrets_stop_working(
    idp: httpx.AsyncClient, idp_app: FastAPI, seeded: Seeded
) -> None:
    async with idp_app.state.sessionmaker() as session, session.begin():
        client = (
            await session.execute(select(models.Client).where(models.Client.client_id == "reader"))
        ).scalar_one()
        for secret in (
            await session.execute(
                select(models.ClientSecret).where(models.ClientSecret.client_pk == client.id)
            )
        ).scalars():
            secret.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.add(
            models.ClientSecret(
                client_pk=client.id,
                secret_hash=hash_secret("revoked"),
                revoked_at=datetime.now(UTC),
            )
        )

    for secret in (seeded.secret, "revoked"):
        response = await idp.post("/token", data=CC, headers=basic("reader", secret))
        assert response.status_code == 401


async def test_old_secret_works_during_grace_period(
    idp: httpx.AsyncClient, idp_app: FastAPI, seeded: Seeded
) -> None:
    async with idp_app.state.sessionmaker() as session, session.begin():
        client = (
            await session.execute(select(models.Client).where(models.Client.client_id == "reader"))
        ).scalar_one()
        session.add(models.ClientSecret(client_pk=client.id, secret_hash=hash_secret("new-secret")))

    old = await idp.post("/token", data=CC, headers=basic("reader", seeded.secret))
    new = await idp.post("/token", data=CC, headers=basic("reader", "new-secret"))

    assert old.status_code == new.status_code == 200


async def test_scope_beyond_the_client_ceiling_is_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post(
        "/token", data={**CC, "scope": "orders:write"}, headers=basic("reader", seeded.secret)
    )

    assert response.status_code == 400 and response.json()["error"] == "invalid_scope"


async def test_scope_of_another_resource_is_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post(
        "/token", data={**CC, "scope": "users:read"}, headers=basic("svc", seeded.secret)
    )

    assert response.json()["error"] == "invalid_scope"


async def test_resource_is_mandatory_and_must_exist(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    missing = await idp.post(
        "/token", data={"grant_type": "client_credentials"}, headers=basic("svc", seeded.secret)
    )
    unknown = await idp.post(
        "/token", data={**CC, "resource": "nope-api"}, headers=basic("svc", seeded.secret)
    )

    assert missing.json()["error"] == "invalid_request"
    assert unknown.json()["error"] == "invalid_target"


@pytest.mark.parametrize(
    "grant", ["password", "implicit", "authorization_code", "refresh_token", "bogus"]
)
async def test_other_grants_are_not_supported_yet(
    idp: httpx.AsyncClient, seeded: Seeded, grant: str
) -> None:
    response = await idp.post(
        "/token", data={**CC, "grant_type": grant}, headers=basic("svc", seeded.secret)
    )

    assert response.status_code == 400 and response.json()["error"] == "unsupported_grant_type"


async def test_malformed_requests_are_rejected(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    headers = basic("svc", seeded.secret)
    repeated = await idp.post(
        "/token",
        content="grant_type=client_credentials&grant_type=client_credentials&resource=orders-api",
        headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
    )
    wrong_type = await idp.post("/token", json=CC, headers=headers)
    huge = await idp.post(
        "/token",
        content="grant_type=client_credentials&x=" + "a" * 20000,
        headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
    )

    assert repeated.status_code == wrong_type.status_code == huge.status_code == 400
    assert {r.json()["error"] for r in (repeated, wrong_type, huge)} == {"invalid_request"}


async def test_token_responses_are_never_cached(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    failure = await idp.post("/token", data=CC, headers=basic("svc", "nope"))

    assert (
        failure.headers["cache-control"] == "no-store" and failure.headers["pragma"] == "no-cache"
    )


# ---- private_key_jwt -------------------------------------------------------------------------


async def test_private_key_jwt_authenticates_a_client(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post("/token", data=assertion_form(make_assertion(seeded.assertion_key)))

    assert response.status_code == 200 and response.json()["scope"] == "orders:read"


async def test_assertion_jti_replay_is_rejected(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    assertion = make_assertion(seeded.assertion_key, jti="fixed-jti")

    first = await idp.post("/token", data=assertion_form(assertion))
    replay = await idp.post("/token", data=assertion_form(assertion))

    assert first.status_code == 200 and replay.status_code == 401


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "http://evil.example/token"},
        {"iss": "someone-else"},
        {"sub": "someone-else"},
        {"jti": None},
        {"exp": int(time.time()) - 120},
        {"exp": int(time.time()) + 3600},
        {"aud": [f"{ISSUER}/token", "https://other-as.example/token"]},
    ],
    ids=[
        "wrong-aud",
        "wrong-iss",
        "wrong-sub",
        "no-jti",
        "expired",
        "lifetime-too-long",
        "list-aud",
    ],
)
async def test_invalid_assertion_claims_are_rejected(
    idp: httpx.AsyncClient, seeded: Seeded, overrides: dict[str, Any]
) -> None:
    response = await idp.post(
        "/token", data=assertion_form(make_assertion(seeded.assertion_key, **overrides))
    )

    assert response.status_code == 401 and response.json()["error"] == "invalid_client"


async def test_assertion_signed_with_another_key_is_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    attacker = ECKey.generate_key("P-256", parameters={"kid": "client-key"})

    response = await idp.post("/token", data=assertion_form(make_assertion(attacker)))

    assert response.status_code == 401


async def test_alg_none_and_hs256_assertions_are_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    good = make_assertion(seeded.assertion_key)
    header, payload, _ = good.split(".")
    none_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()

    none = await idp.post("/token", data=assertion_form(f"{none_header}.{payload}."))
    hs256 = await idp.post("/token", data=assertion_form(_hs256_assertion(seeded)))

    assert none.status_code == hs256.status_code == 401


def _hs256_assertion(seeded: Seeded) -> str:
    from joserfc.jwk import OctKey

    now = int(time.time())
    claims = {
        "iss": "jwt-client",
        "sub": "jwt-client",
        "aud": f"{ISSUER}/token",
        "exp": now + 60,
        "jti": "x",
    }
    return jwt.encode({"alg": "HS256"}, claims, OctKey.import_key("shared"), algorithms=["HS256"])


async def test_client_must_use_its_registered_auth_method(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    jwt_client_with_secret = await idp.post(
        "/token", data=CC, headers=basic("jwt-client", seeded.secret)
    )
    svc_with_assertion = await idp.post(
        "/token", data=assertion_form(make_assertion(seeded.assertion_key, client_id="svc"))
    )

    assert jwt_client_with_secret.status_code == svc_with_assertion.status_code == 401


async def test_two_auth_methods_at_once_are_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post(
        "/token",
        data=assertion_form(make_assertion(seeded.assertion_key)),
        headers=basic("svc", seeded.secret),
    )

    assert response.status_code == 400 and response.json()["error"] == "invalid_request"


async def test_malformed_unverified_assertion_payload_is_a_clean_401(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    for payload in (b"[1]", b'"text"', b"123", b"null"):
        encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode()

        response = await idp.post("/token", data=assertion_form(f"e30.{encoded}.sig"))

        assert response.status_code == 401
        assert response.json()["error"] == "invalid_client"


async def test_assertion_without_kid_is_rejected(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    from joserfc import jwt as jose_jwt

    now = int(time.time())
    claims = {
        "iss": "jwt-client",
        "sub": "jwt-client",
        "aud": f"{ISSUER}/token",
        "exp": now + 60,
        "jti": "no-kid",
    }
    token = jose_jwt.encode({"alg": "ES256"}, claims, seeded.assertion_key, algorithms=["ES256"])

    response = await idp.post("/token", data=assertion_form(token))

    assert response.status_code == 401


async def test_oversized_declared_and_streamed_bodies_are_rejected(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    headers = {**basic("svc", seeded.secret), "Content-Type": "application/x-www-form-urlencoded"}

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(40):
            yield b"a" * 1024

    declared = await idp.post("/token", content=b"x" * 20000, headers=headers)
    streamed = await idp.post("/token", content=chunks(), headers=headers)

    assert declared.status_code == streamed.status_code == 400


async def test_token_endpoint_is_rate_limited_before_any_hashing(
    idp_app: FastAPI, settings: Any, seeded: Seeded
) -> None:
    from asgi_lifespan import LifespanManager
    from idp.main import create_app

    limited = create_app(settings.model_copy(update={"token_rate_limit_per_client": 2}))
    async with LifespanManager(limited):
        transport = httpx.ASGITransport(app=limited)
        async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as client:
            statuses = [
                (await client.post("/token", data=CC, headers=basic("ghost", "x"))).status_code
                for _ in range(4)
            ]
            blocked = await client.post("/token", data=CC, headers=basic("ghost", "x"))

    assert statuses == [401, 401, 429, 429]
    assert blocked.json()["error"] == "temporarily_unavailable"
    assert blocked.headers["retry-after"] == "60"
