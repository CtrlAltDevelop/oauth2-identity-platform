import httpx
from joserfc.jwk import KeySet


async def test_jwks_serves_a_valid_es256_public_key(idp: httpx.AsyncClient) -> None:
    response = await idp.get("/jwks.json")

    assert response.status_code == 200
    assert "max-age=600" in response.headers["cache-control"]
    keys = response.json()["keys"]
    assert len(keys) == 1
    assert keys[0]["alg"] == "ES256" and keys[0]["crv"] == "P-256"
    assert "d" not in keys[0]
    KeySet.import_key_set(response.json())  # parses as a real JWK set
