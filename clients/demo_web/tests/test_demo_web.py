import base64
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from demo_web import main as demo
from joserfc import jwt
from joserfc.jwk import ECKey

REAL_CLIENT = httpx.AsyncClient
ISSUER = "http://localhost:8000"


def unsigned(claims: dict[str, Any]) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"e30.{body}.sig"


@pytest.fixture
def idp_key() -> ECKey:
    return ECKey.generate_key("P-256", parameters={"kid": "k1"})


@pytest.fixture
def upstream(monkeypatch: pytest.MonkeyPatch, idp_key: ECKey) -> list[httpx.Request]:
    """The demo app talks to the IdP and orders-api with httpx: answer both from here."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/token":
            return httpx.Response(200, json={"access_token": unsigned({"sid": "sid-1", "sub": "u"}),
                                             "id_token": "idt", "token_type": "Bearer"})  # fmt: skip
        if request.url.path == "/jwks.json":
            return httpx.Response(200, json={"keys": [idp_key.as_dict(private=False)]})
        if request.url.path == "/orders":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw),
    )
    return seen


def app_client() -> httpx.AsyncClient:
    app = demo.create_app(demo.Settings(session_secret="test-secret"))  # noqa: S106
    return REAL_CLIENT(transport=httpx.ASGITransport(app=app), base_url="http://localhost:3000")


async def sign_in(c: httpx.AsyncClient) -> None:
    login = await c.get("/login")
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
    done = await c.get("/callback", params={"code": "c", "state": state, "iss": ISSUER})
    assert done.status_code == 302 and done.headers["location"] == "/debug"


async def test_login_sends_a_pkce_s256_request_with_state_and_resource(
    upstream: list[httpx.Request],
) -> None:
    c = app_client()

    response = await c.get("/login")
    query = parse_qs(urlsplit(response.headers["location"]).query)

    assert response.status_code == 302 and response.headers["location"].startswith(
        f"{ISSUER}/authorize?"
    )
    assert query["code_challenge_method"] == ["S256"] and len(query["code_challenge"][0]) == 43
    assert query["resource"] == ["orders-api"] and len(query["state"][0]) >= 8


@pytest.mark.parametrize(
    ("override", "fragment"),
    [({"state": "wrong"}, "State mismatch"), ({"iss": "http://evil.test"}, "issuer"),
     ({"error": "access_denied"}, "access_denied")],
)  # fmt: skip
async def test_callback_rejects_csrf_mixup_and_errors(
    upstream: list[httpx.Request], override: dict[str, str], fragment: str
) -> None:
    c = app_client()
    login = await c.get("/login")
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]

    response = await c.get(
        "/callback", params={"code": "c", "state": state, "iss": ISSUER, **override}
    )

    assert response.status_code == 400 and fragment in response.text


async def test_callback_without_a_started_flow_is_refused(upstream: list[httpx.Request]) -> None:
    assert (
        await app_client().get("/callback", params={"code": "c", "state": "x", "iss": ISSUER})
    ).status_code == 400


async def test_signed_in_pages_and_orders_call(upstream: list[httpx.Request]) -> None:
    c = app_client()
    assert (await c.get("/debug")).headers["location"] == "/"
    await sign_in(c)

    debug = await c.get("/debug")
    orders = await c.get("/orders")
    home = await c.get("/")

    assert "sid-1" in debug.text and orders.status_code == 200 and "Sign out" in home.text
    assert upstream[-1].headers["authorization"].startswith("Bearer ")


async def test_logout_ends_the_local_session_then_asks_the_idp(
    upstream: list[httpx.Request],
) -> None:
    c = app_client()
    await sign_in(c)

    out = await c.post("/logout")
    after = await c.get("/debug")

    query = parse_qs(urlsplit(out.headers["location"]).query)
    assert out.headers["location"].startswith(f"{ISSUER}/logout?") and query["id_token_hint"] == [
        "idt"
    ]
    assert query["post_logout_redirect_uri"] and after.headers["location"] == "/"
    assert (await c.post("/logout")).headers["location"] == "/"  # nothing to hand the IdP any more


def logout_token(key: ECKey, **over: Any) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": "demo-web", "iat": now, "exp": now + 120, "jti": "j1", "sid": "sid-1",
              "events": {demo.BACKCHANNEL_EVENT: {}}, **over}  # fmt: skip
    typ = claims.pop("typ_", "logout+jwt")
    return jwt.encode({"alg": "ES256", "kid": "k1", "typ": typ}, claims, key, algorithms=["ES256"])


async def test_back_channel_logout_drops_the_matching_session(
    upstream: list[httpx.Request], idp_key: ECKey
) -> None:
    c = app_client()
    await sign_in(c)

    ok = await c.post("/backchannel-logout", data={"logout_token": logout_token(idp_key)})
    after = await c.get("/debug")

    assert ok.status_code == 200 and after.headers["location"] == "/"


@pytest.mark.parametrize(
    "mutate",
    [lambda k: logout_token(k, aud="someone-else"), lambda k: logout_token(k, iss="http://evil.test"),
     lambda k: logout_token(k, nonce="n"), lambda k: logout_token(k, events={}),
     lambda k: logout_token(k, sid=""), lambda k: logout_token(k, exp=1),
     lambda k: logout_token(ECKey.generate_key("P-256", parameters={"kid": "k1"})),
     lambda k: "not-a-jwt"],
)  # fmt: skip
async def test_back_channel_logout_rejects_anything_unsound(
    upstream: list[httpx.Request], idp_key: ECKey, mutate: Callable[[ECKey], str]
) -> None:
    c = app_client()
    await sign_in(c)

    response = await c.post("/backchannel-logout", data={"logout_token": mutate(idp_key)})

    assert response.status_code == 400
    assert (await c.get("/debug")).status_code == 200  # the session is untouched
