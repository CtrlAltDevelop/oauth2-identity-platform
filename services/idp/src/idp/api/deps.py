from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from idp.domain.errors import OAuthError
from idp.infra.db.repos_admin import (
    ApprovalRepository,
    AuditRepository,
    ClientSessionRepository,
    RoleRepository,
    UserAdminRepository,
)
from idp.infra.db.repos_auth import (
    AuthRequestRepository,
    CodeRepository,
    ConsentRepository,
    ParRepository,
    RefreshTokenRepository,
    SessionRepository,
    UserRepository,
)
from idp.infra.db.repos_flows import DeviceCodeRepository, ExchangePolicyRepository
from idp.infra.db.repos_mfa import (
    EmailTokenRepository,
    PasskeyRepository,
    RecoveryCodeRepository,
    TotpRepository,
)
from idp.infra.db.repositories import ClientRepository, KeyRepository, ResourceRepository
from idp.services.account_mail import AccountMailService
from idp.services.admin import AdminService
from idp.services.admin_actions import AdminActions, ApprovalService
from idp.services.audit import AuditService
from idp.services.authorize import AuthorizeService
from idp.services.client_auth import ClientAuthenticator
from idp.services.device import DeviceService
from idp.services.exchange import ExchangeService
from idp.services.keys import KeyService
from idp.services.logout import LogoutService
from idp.services.mfa import MfaService
from idp.services.passkeys import PasskeyService
from idp.services.privacy import PrivacyService
from idp.services.revocation import AccessTokenDecoder, RevocationService
from idp.services.sessions import SessionService
from idp.services.token import TokenPolicy, TokenService
from idp.services.webhooks import WebhookService


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """One transaction per request. An OAuthError rolls back unless it asks to `persist`."""
    async with request.app.state.sessionmaker() as session:
        try:
            yield session
        except OAuthError as exc:
            await (session.commit() if exc.persist else session.rollback())
            raise
        except BaseException:
            await session.rollback()
            raise
        else:
            await session.commit()


def key_service(request: Request, session: AsyncSession) -> KeyService:
    state = request.app.state
    return KeyService(
        KeyRepository(session),
        state.settings.master_key_bytes,
        state.key_cache,
        getattr(state, "vault", None),
    )


def client_authenticator(request: Request, session: AsyncSession) -> ClientAuthenticator:
    state = request.app.state
    return ClientAuthenticator(
        ClientRepository(session),
        state.jti_store,
        state.settings.token_endpoint_url,
        state.settings.issuer,
    )


def token_service(request: Request, session: AsyncSession) -> TokenService:
    settings = request.app.state.settings
    return TokenService(
        ResourceRepository(session),
        key_service(request, session),
        CodeRepository(session),
        UserRepository(session),
        RefreshTokenRepository(session),
        SessionRepository(session),
        request.app.state.denylist,
        TokenPolicy(
            settings.issuer,
            settings.access_token_ttl,
            settings.refresh_ttl,
            settings.refresh_idle,
            settings.refresh_public_ttl,
        ),
        audit_service(request, session),
        DeviceCodeRepository(session),
    )


def authorize_service(request: Request, session: AsyncSession) -> AuthorizeService:
    settings = request.app.state.settings
    return AuthorizeService(
        ClientRepository(session),
        ResourceRepository(session),
        AuthRequestRepository(session),
        CodeRepository(session),
        ConsentRepository(session),
        ClientSessionRepository(session),
        ParRepository(session),
        settings.issuer,
        settings.auth_request_ttl,
        settings.code_ttl,
        frozenset(t for t in settings.rar_types.split(",") if t.strip()),
    )


def session_repository(session: AsyncSession) -> SessionRepository:
    return SessionRepository(session)


def revocation_service(request: Request, session: AsyncSession) -> RevocationService:
    settings = request.app.state.settings
    return RevocationService(
        RefreshTokenRepository(session),
        SessionRepository(session),
        ResourceRepository(session),
        request.app.state.denylist,
        AccessTokenDecoder(KeyRepository(session), settings.issuer),
    )


def mfa_service(request: Request, session: AsyncSession) -> MfaService:
    settings = request.app.state.settings
    return MfaService(
        TotpRepository(session),
        RecoveryCodeRepository(session),
        PasskeyRepository(session),
        settings.master_key_bytes,
        settings.webauthn_rp_name,
    )


def passkey_service(request: Request, session: AsyncSession) -> PasskeyService:
    state = request.app.state
    return PasskeyService(
        PasskeyRepository(session),
        state.challenges,
        state.settings.issuer,
        state.settings.webauthn_rp_name,
    )


def account_mail_service(request: Request, session: AsyncSession) -> AccountMailService:
    state = request.app.state
    return AccountMailService(
        UserRepository(session),
        EmailTokenRepository(session),
        state.mailer,
        SessionRepository(session),
        RefreshTokenRepository(session),
        state.denylist,
        state.settings.issuer,
        not state.settings.is_https,
        UserAdminRepository(session),
    )


def audit_service(request: Request, session: AsyncSession) -> AuditService:
    ip = request.client.host if request.client else None
    return AuditService(AuditRepository(session), ip, request.headers.get("user-agent"))


def session_service(request: Request, session: AsyncSession) -> SessionService:
    state = request.app.state
    return SessionService(
        SessionRepository(session),
        RefreshTokenRepository(session),
        ClientSessionRepository(session),
        ClientRepository(session),
        state.denylist,
        key_service(request, session),
        state.notifier,
        audit_service(request, session),
        state.settings.issuer,
        webhook_service(request, session),
    )


def logout_service(request: Request, session: AsyncSession) -> LogoutService:
    return LogoutService(
        ClientRepository(session), KeyRepository(session), request.app.state.settings.issuer
    )


def role_repository(session: AsyncSession) -> RoleRepository:
    return RoleRepository(session)


def exchange_service(request: Request, session: AsyncSession) -> ExchangeService:
    settings = request.app.state.settings
    return ExchangeService(
        ExchangePolicyRepository(session),
        ResourceRepository(session),
        AccessTokenDecoder(KeyRepository(session), settings.issuer),
        request.app.state.denylist,
        key_service(request, session),
        audit_service(request, session),
        settings.issuer,
    )


def device_codes(session: AsyncSession) -> DeviceCodeRepository:
    return DeviceCodeRepository(session)


def device_service(request: Request, session: AsyncSession) -> DeviceService:
    return DeviceService(
        DeviceCodeRepository(session),
        ResourceRepository(session),
        request.app.state.settings.issuer,
    )


def approval_service(request: Request, session: AsyncSession, actor: str) -> ApprovalService:
    audit = audit_service(request, session)
    actions = AdminActions(
        AdminService(session, actor, audit),
        key_service(request, session),
        ExchangePolicyRepository(session),
        UserAdminRepository(session),
        session_service(request, session),
        request.app.state.denylist,
        audit,
        webhook_service(request, session),
    )
    return ApprovalService(ApprovalRepository(session), actions, audit)


def webhook_service(request: Request, session: AsyncSession) -> WebhookService:
    return WebhookService(session, request.app.state.settings.master_key_bytes)


def privacy_service(request: Request, session: AsyncSession) -> PrivacyService:
    return PrivacyService(
        session,
        session_service(request, session),
        audit_service(request, session),
        webhook_service(request, session),
    )
