import base64
import hashlib
import json

import httpx
import pytest
from idp_client import DpopKey, IdpClient, TokenError, pkce_pair
from joserfc import jws


def claims_of(proof: str) -> dict[str, object]:
    return dict(json.loads(jws.extract_compact(proof.encode()).payload))


def test_pkce_pair_is_s256_of_a_long_verifier() -> None:
    verifier, challenge = pkce_pair()

    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    assert challenge == expected.decode() and 43 <= len(verifier) <= 128
    assert pkce_pair()[0] != verifier


def test_proof_binds_method_url_nonce_and_token_without_the_query() -> None:
    key = DpopKey()

    proof = key.proof("get", "https://api.test/orders?page=2#x", nonce="n1", access_token="tok")
    claims = claims_of(proof)

    assert claims["htm"] == "GET" and claims["htu"] == "https://api.test/orders"
    assert claims["nonce"] == "n1"
    assert (
        claims["ath"]
        == base64.urlsafe_b64encode(hashlib.sha256(b"tok").digest()).rstrip(b"=").decode()
    )
    assert claims_of(key.proof("GET", "https://api.test/orders"))["jti"] != claims["jti"]
    header = jws.extract_compact(proof.encode()).protected
    assert header["typ"] == "dpop+jwt" and "d" not in header["jwk"]  # never the private key


def idp(handler: object) -> httpx.MockTransport:
    return httpx.MockTransport(handler)  # type: ignore[arg-type]


async def test_nonce_challenge_is_answered_once_automatically() -> None:
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        proof = claims_of(request.headers["dpop"])
        seen.append(proof)
        if "nonce" not in proof:
            return httpx.Response(
                400, json={"error": "use_dpop_nonce"}, headers={"DPoP-Nonce": "srv-nonce"}
            )
        return httpx.Response(200, json={"access_token": "a", "token_type": "DPoP"})

    client = IdpClient("https://idp.test", "svc", "s3", dpop=DpopKey(), transport=idp(handler))

    token = await client.client_credentials("orders-api", scope="orders:read")

    assert token["token_type"] == "DPoP" and len(seen) == 2 and seen[1]["nonce"] == "srv-nonce"


async def test_errors_become_token_errors_and_public_clients_send_client_id() -> None:
    forms: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        forms.append(request.content.decode())
        return httpx.Response(400, json={"error": "invalid_grant", "error_description": "nope"})

    client = IdpClient("https://idp.test/", "web", transport=idp(handler))

    with pytest.raises(TokenError) as raised:
        await client.refresh("rt", scope="orders:read")

    assert raised.value.error == "invalid_grant" and "client_id=web" in forms[0]
    assert "authorization" not in {k.lower() for k in httpx.Request("POST", "http://x").headers}


async def test_a_non_json_failure_is_a_server_error() -> None:
    client = IdpClient(
        "https://idp.test",
        "svc",
        "s3",
        transport=idp(lambda r: httpx.Response(502, text="bad gateway")),
    )

    with pytest.raises(TokenError) as raised:
        await client.client_credentials("orders-api")

    assert raised.value.error == "server_error"


async def test_par_url_carries_only_a_reference_and_binds_the_code_to_the_key() -> None:
    pushed: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        pushed.append(request.content.decode())
        return httpx.Response(
            201, json={"request_uri": "urn:ietf:params:oauth:request_uri:abc", "expires_in": 90}
        )

    key = DpopKey()
    client = IdpClient("https://idp.test", "web", dpop=key, transport=idp(handler))

    url, verifier = await client.authorization_request(
        "https://app.test/cb", "orders:read", "orders-api", "state1234", use_par=True
    )

    assert "request_uri=urn" in url and "code_challenge" not in url and verifier
    assert f"dpop_jkt={key.thumbprint}" in pushed[0]
    plain, _ = await IdpClient("https://idp.test", "web").authorization_request(
        "https://app.test/cb", "orders:read", "orders-api", "state1234"
    )
    assert "code_challenge=" in plain and "code_challenge_method=S256" in plain


def test_authorization_headers_use_dpop_only_for_bound_tokens() -> None:
    client = IdpClient("https://idp.test", "svc", dpop=DpopKey())

    bound = client.authorization_headers(
        {"access_token": "t", "token_type": "DPoP"}, "GET", "https://api.test/x"
    )
    plain = client.authorization_headers(
        {"access_token": "t", "token_type": "Bearer"}, "GET", "https://api.test/x"
    )

    assert bound["Authorization"] == "DPoP t" and "DPoP" in bound
    assert plain == {"Authorization": "Bearer t"}
