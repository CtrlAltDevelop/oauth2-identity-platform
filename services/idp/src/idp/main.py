import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis
from resource_guard import DenylistChecker, build_guard

from idp.api import (
    account,
    admin,
    admin_ops,
    device,
    discovery,
    federation,
    health,
    jwks,
    login_mfa,
    metrics,
    panel,
    panel_ops,
    par,
    passkey_offer,
    recover,
    registration,
    session_pages,
    token,
    userinfo,
    web,
)
from idp.bootstrap import ensure_oidc_resource
from idp.config import Settings, get_settings
from idp.domain.errors import OAuthError
from idp.infra.backchannel import BackchannelNotifier, parse_networks
from idp.infra.challenges import ChallengeStore, InMemoryChallengeStore, RedisChallengeStore
from idp.infra.crypto.vault import VaultTransit
from idp.infra.db.repositories import KeyRepository
from idp.infra.db.session import create_all, create_engine, create_sessionmaker
from idp.infra.denylist import Denylist, InMemoryDenylist, RedisDenylist
from idp.infra.mailer import DeferredMailer, LogMailer, Mailer, SmtpMailer
from idp.infra.metrics import OAUTH_ERRORS
from idp.infra.ratelimit import InMemoryRateLimiter, RateLimiter, RedisRateLimiter
from idp.infra.replay import InMemoryJtiStore, JtiStore, RedisJtiStore
from idp.logging import configure_logging
from idp.middleware import (
    AdminPlaneMiddleware,
    ObservabilityMiddleware,
    OriginCheckMiddleware,
    _origin,
)
from idp.services.cleanup import run_cleanup_loop
from idp.services.dpop import DpopNonces
from idp.services.keys import KeyService, PrivateKeyCache
from idp.services.webhooks import run_webhook_loop
from idp.telemetry import setup_tracing
from idp.web.support import BASE_DIR, SecurityHeadersMiddleware

ADMIN_AUDIENCE = "idp-admin"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
log = structlog.get_logger()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(settings.database_url)
        if settings.is_lite:
            await create_all(engine)
        sessionmaker = create_sessionmaker(engine)
        redis = Redis.from_url(settings.redis_url) if settings.redis_url else None
        jti_store: JtiStore = RedisJtiStore(redis) if redis else InMemoryJtiStore()
        rate_limiter: RateLimiter = RedisRateLimiter(redis) if redis else InMemoryRateLimiter()
        denylist: Denylist = RedisDenylist(redis) if redis else InMemoryDenylist()
        app.state.settings = settings
        app.state.denylist = denylist
        challenges: ChallengeStore = (
            RedisChallengeStore(redis) if redis else InMemoryChallengeStore()
        )
        app.state.challenges = challenges
        mailer: Mailer = (
            SmtpMailer(settings.smtp_host, settings.smtp_port, settings.smtp_from)
            if settings.smtp_host
            else LogMailer()
        )
        app.state.mailer = DeferredMailer(mailer)
        app.state.notifier = BackchannelNotifier(parse_networks(settings.egress_allowed_networks))
        app.state.nonces = DpopNonces(settings.master_key_bytes)
        app.state.rate_limiter = rate_limiter
        app.state.sessionmaker = sessionmaker
        app.state.jti_store = jti_store
        app.state.key_cache = PrivateKeyCache()
        app.state.vault = (
            VaultTransit(
                settings.vault_addr,
                settings.vault_token.get_secret_value(),
                settings.vault_key,
                getattr(app.state, "vault_transport", None),
            )
            if settings.keystore == "vault"
            else None
        )

        async def local_jwks() -> dict[str, Any]:  # the IdP verifies admin tokens against itself
            async with sessionmaker() as jwks_session:
                keys = await KeyRepository(jwks_session).list_public_jwks()
            return {"keys": keys}

        app.state.admin_guard = build_guard(
            settings.issuer,
            ADMIN_AUDIENCE,
            f"{settings.issuer}/jwks.json",
            fetch=local_jwks,
            revocation=DenylistChecker(denylist.is_denied),
        )
        async with sessionmaker() as session, session.begin():
            await KeyService(
                KeyRepository(session),
                settings.master_key_bytes,
                app.state.key_cache,
                app.state.vault,
            ).ensure_active_key()
            await ensure_oidc_resource(session)
        cleanup = (
            asyncio.create_task(run_cleanup_loop(sessionmaker, settings.cleanup_interval))
            if settings.cleanup_interval
            else None
        )
        webhook_loop = (
            asyncio.create_task(
                run_webhook_loop(
                    sessionmaker,
                    settings.master_key_bytes,
                    settings.webhook_interval,
                    parse_networks(settings.egress_allowed_networks),
                )
            )
            if settings.webhook_interval
            else None
        )
        yield
        if webhook_loop:
            webhook_loop.cancel()
        if cleanup:
            cleanup.cancel()
        if redis:
            await redis.aclose()
        await engine.dispose()

    app = FastAPI(title="IdP", docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.exception_handler(OAuthError)
    async def oauth_error_handler(request: Request, exc: OAuthError) -> JSONResponse:
        OAUTH_ERRORS.labels(exc.error).inc()
        log.warning(
            "oauth.error",
            error=exc.error,
            reason=exc.reason,
            path=request.url.path,
            ip=request.client.host if request.client else None,
        )
        return JSONResponse(
            {"error": exc.error, "error_description": exc.description},
            status_code=exc.status,
            headers={**NO_STORE, **exc.headers},
        )

    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_https)
    app.add_middleware(OriginCheckMiddleware, allowed_origins={_origin(settings.issuer)})
    app.add_middleware(
        AdminPlaneMiddleware,
        admin_host=settings.admin_host,
        allowed_ips=settings.admin_allowed_ips,
    )
    app.add_middleware(ObservabilityMiddleware)  # outermost: sees every request
    if settings.otel_endpoint:
        setup_tracing(app, settings.otel_endpoint)
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    app.include_router(health.router)
    app.include_router(metrics.router)
    app.include_router(discovery.router)
    app.include_router(jwks.router)
    app.include_router(token.router)
    app.include_router(userinfo.router)
    app.include_router(par.router)
    app.include_router(device.router)
    app.include_router(federation.router)
    app.include_router(web.router)
    app.include_router(login_mfa.router)
    app.include_router(account.router)
    app.include_router(recover.router)
    app.include_router(passkey_offer.router)
    app.include_router(session_pages.router)
    app.include_router(
        panel_ops.router
    )  # before panel: its fixed paths win over /apps/{id}/{action}
    app.include_router(panel.router)
    app.include_router(admin.router)
    app.include_router(admin_ops.router)
    app.include_router(registration.router)
    return app
