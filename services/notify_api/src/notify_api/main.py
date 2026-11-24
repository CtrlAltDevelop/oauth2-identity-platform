from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from resource_guard import Principal, build_guard
from resource_guard.jwks import Fetcher

from notify_api.config import Settings

MAX_KEPT = 100


class NotificationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=500)


def create_app(settings: Settings | None = None, jwks_fetch: Fetcher | None = None) -> FastAPI:
    settings = settings or Settings()
    guard = build_guard(
        settings.issuer,
        settings.audience,
        settings.jwks_url,
        jwks_fetch,
        public_url=settings.public_url or None,
        mtls_cert_header=settings.mtls_cert_header or None,
    )
    # ponytail: in-memory outbox for the demo; a real service would queue and deliver
    sent: list[dict[str, str]] = []
    app = FastAPI(title="notify-api", docs_url=None, redoc_url=None)
    Sender = Annotated[Principal, Depends(guard.require_scopes("notify:send"))]  # noqa: N806

    def delegated(principal: Principal) -> Principal:
        """Only tokens from a token exchange (they carry `act`) may send: never a direct login."""
        if principal.actor is None:
            raise HTTPException(status_code=403, detail="Forbidden")
        return principal

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/notify", status_code=202)
    async def notify(body: NotificationIn, principal: Sender) -> dict[str, str]:
        delegated(principal)
        entry = {"to": principal.sub, "by": principal.actor or "", "message": body.message}
        sent.append(entry)
        del sent[:-MAX_KEPT]
        return {"status": "queued"}

    @app.get("/notify")
    async def outbox(principal: Sender) -> list[dict[str, str]]:
        delegated(principal)
        return [m for m in sent if m["to"] == principal.sub]

    return app
