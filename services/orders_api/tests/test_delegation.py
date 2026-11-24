from collections.abc import Callable

import httpx
import pytest
from orders_api import notify
from orders_api.config import Settings
from orders_api.main import create_app
from resource_guard.testing import FakeIssuer

REAL = httpx.AsyncClient


def settings() -> Settings:
    return Settings(issuer="http://idp.test", jwks_url="x", client_id="orders-svc", client_secret="s3",  # noqa: S106
                    token_url="http://idp.test/token", notify_url="http://notify.test")  # fmt: skip


def patch_http(
    monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response]
) -> None:
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: REAL(transport=httpx.MockTransport(handler), **kw)
    )


async def test_exchanges_the_users_token_then_notifies_with_the_new_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == "/token":
            return httpx.Response(200, json={"access_token": "delegated"})
        return httpx.Response(202)

    patch_http(monkeypatch, handler)

    sent = await notify.notify_order_created(settings(), "user-token", "pen")

    form = calls[0].content.decode()
    assert sent and "subject_token=user-token" in form and "audience=notify-api" in form
    assert calls[0].headers["authorization"].startswith("Basic ")
    assert calls[1].headers["authorization"] == "Bearer delegated"  # never the user's own token


@pytest.mark.parametrize("failing", ["/token", "/notify"])
async def test_a_failed_notification_is_reported_not_raised(
    monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    patch_http(
        monkeypatch,
        lambda r: (
            httpx.Response(500)
            if r.url.path == failing
            else httpx.Response(200, json={"access_token": "d"})
        ),
    )

    assert await notify.notify_order_created(settings(), "t", "pen") is False


async def test_delegation_is_off_without_a_client_id() -> None:
    assert (
        await notify.notify_order_created(
            Settings(issuer="http://idp.test", jwks_url="x"), "t", "pen"
        )
        is False
    )


async def test_orders_notifies_for_user_tokens_but_never_for_service_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issuer = FakeIssuer()
    told: list[str] = []

    async def fake_notify(cfg: Settings, token: str, item: str) -> bool:
        told.append(item)
        return True

    monkeypatch.setattr("orders_api.main.notify_order_created", fake_notify)
    app = create_app(Settings(issuer=issuer.issuer, jwks_url="x"), jwks_fetch=issuer.fetch)
    c = REAL(transport=httpx.ASGITransport(app=app), base_url="http://orders.test")
    user = {
        "Authorization": f"Bearer {issuer.mint(sub='u1', scope='orders:write', sub_type='user')}"
    }
    machine = {"Authorization": f"Bearer {issuer.mint(sub='svc', scope='orders:write')}"}

    await c.post("/orders", json={"item": "pen", "quantity": 1}, headers=user)
    await c.post("/orders", json={"item": "ink", "quantity": 1}, headers=machine)

    assert told == ["pen"]
