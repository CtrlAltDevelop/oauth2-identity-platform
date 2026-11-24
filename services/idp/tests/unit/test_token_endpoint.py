import base64

import httpx
from joserfc import jwt
from joserfc.jwk import KeySet
from support import Seeded


def basic(client_id: str, secret: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()}


async def test_client_credentials_issues_a_rfc9068_access_token(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post(
        "/token",
        data={"grant_type": "client_credentials", "resource": "orders-api", "scope": "orders:read"},
        headers=basic("svc", seeded.secret),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 300
    assert body["scope"] == "orders:read"
    assert "refresh_token" not in body and "id_token" not in body
    jwks = KeySet.import_key_set((await idp.get("/jwks.json")).json())
    token = jwt.decode(body["access_token"], jwks, algorithms=["ES256"])
    assert token.header["typ"] == "at+jwt"
    claims = token.claims
    assert claims["iss"] == "http://idp.test"
    assert claims["sub"] == claims["client_id"] == "svc"
    assert claims["sub_type"] == "client"
    assert claims["aud"] == "orders-api"
    assert claims["exp"] - claims["iat"] == 300
    assert claims["jti"]


async def test_omitted_scope_grants_the_clients_scopes_for_that_resource_only(
    idp: httpx.AsyncClient, seeded: Seeded
) -> None:
    response = await idp.post(
        "/token",
        data={"grant_type": "client_credentials", "resource": "orders-api"},
        headers=basic("svc", seeded.secret),
    )

    assert response.json()["scope"] == "orders:read orders:write"


async def test_each_token_has_a_unique_jti(idp: httpx.AsyncClient, seeded: Seeded) -> None:
    data = {"grant_type": "client_credentials", "resource": "orders-api"}
    first = await idp.post("/token", data=data, headers=basic("svc", seeded.secret))
    second = await idp.post("/token", data=data, headers=basic("svc", seeded.secret))

    def jti(resp: httpx.Response) -> str:
        return str(
            jwt.decode(
                resp.json()["access_token"], KeySet.import_key_set(idp_jwks), algorithms=["ES256"]
            ).claims["jti"]
        )

    idp_jwks = (await idp.get("/jwks.json")).json()
    assert jti(first) != jti(second)
