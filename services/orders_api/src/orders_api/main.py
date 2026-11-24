from typing import Annotated
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from resource_guard import (
    DenylistChecker,
    IntrospectionChecker,
    Principal,
    ResourceGuard,
    RevocationChecker,
    build_guard,
)
from resource_guard.jwks import Fetcher

from orders_api.config import Settings
from orders_api.notify import notify_order_created


class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item: str = Field(min_length=1, max_length=200)
    quantity: int = Field(ge=1, le=1000)


class Order(OrderIn):
    id: UUID


def _revocation_checker(settings: Settings) -> RevocationChecker | None:
    if settings.revocation == "denylist":
        redis = Redis.from_url(settings.redis_url)
        return DenylistChecker(lambda key: _exists(redis, key))
    if settings.revocation == "introspect":
        return IntrospectionChecker(
            settings.introspect_url,
            settings.introspect_client_id,
            settings.introspect_client_secret,
        )
    return None


def _replay_claim(settings: Settings):  # type: ignore[no-untyped-def]
    """Shared proof-replay store when Redis is configured, so replicas agree (spec §10.6)."""
    if not settings.redis_url:
        return None
    redis = Redis.from_url(settings.redis_url)

    async def claim(key: str, ttl: int) -> bool:
        return bool(await redis.set(f"jti:{key}", "1", nx=True, ex=ttl))

    return claim


async def _exists(redis: Redis, key: str) -> bool:
    return bool(await redis.exists(key))


def create_app(settings: Settings | None = None, jwks_fetch: Fetcher | None = None) -> FastAPI:
    settings = settings or Settings()
    guard: ResourceGuard = build_guard(
        settings.issuer,
        settings.audience,
        settings.jwks_url,
        jwks_fetch,
        revocation=_revocation_checker(settings),
        public_url=settings.public_url or None,
        mtls_cert_header=settings.mtls_cert_header or None,
        dpop_replay=_replay_claim(settings),
    )
    # ponytail: in-memory store keyed by owner (sub); replace with a DB when orders matter.
    store: dict[str, dict[UUID, Order]] = {}

    def owner(principal: Principal) -> str:
        # machine and user subjects are separate namespaces: a client_id must never alias a user
        return f"{'client' if principal.is_machine else 'user'}:{principal.sub}"

    app = FastAPI(title="orders-api", docs_url=None, redoc_url=None)

    ReadPrincipal = Annotated[Principal, Depends(guard.require_scopes("orders:read"))]  # noqa: N806
    WritePrincipal = Annotated[Principal, Depends(guard.require_scopes("orders:write"))]  # noqa: N806

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/orders")
    async def list_orders(principal: ReadPrincipal) -> list[Order]:
        return list(store.get(owner(principal), {}).values())

    @app.get("/orders/{order_id}")
    async def get_order(order_id: UUID, principal: ReadPrincipal) -> Order:
        order = store.get(owner(principal), {}).get(order_id)
        if order is None:  # someone else's order looks exactly like a missing one (BOLA)
            raise HTTPException(status_code=404, detail="Not found")
        return order

    DeletePrincipal = Annotated[  # noqa: N806
        Principal, Depends(guard.require_scopes("orders:write", acr="urn:idp:acr:mfa"))
    ]

    @app.delete("/orders/{order_id}", status_code=204)
    async def delete_order(order_id: UUID, principal: DeletePrincipal) -> None:
        """Destructive: needs a token from a two-step sign-in (step-up, spec §11.5)."""
        if store.get(owner(principal), {}).pop(order_id, None) is None:
            raise HTTPException(status_code=404, detail="Not found")

    @app.post("/orders", status_code=201)
    async def create_order(body: OrderIn, principal: WritePrincipal, request: Request) -> Order:
        order = Order(id=uuid4(), **body.model_dump())
        store.setdefault(owner(principal), {})[order.id] = order
        if not principal.is_machine:  # delegate on behalf of a user, never for a service token
            user_token = request.headers.get("authorization", "").partition(" ")[2].strip()
            await notify_order_created(settings, user_token, order.item)
        return order

    return app
