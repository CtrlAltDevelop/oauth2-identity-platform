"""Helpers to create resources and clients. Used by the dev seed script and by tests.

Production registration goes through the Admin API (Phase 2, §31), not through here.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from idp.domain.entities import AUTH_BASIC, AUTH_NONE, GRANT_CLIENT_CREDENTIALS
from idp.infra.crypto.hashing import hash_secret
from idp.infra.db import models


async def add_resource(
    session: AsyncSession, identifier: str, scopes: list[str], ttl: int | None = None
) -> models.Resource:
    resource = models.Resource(identifier=identifier, name=identifier, access_token_ttl=ttl)
    session.add(resource)
    await session.flush()
    for name in scopes:
        session.add(models.Scope(name=name, resource_id=resource.id))
    await session.flush()
    return resource


async def add_client(  # noqa: PLR0913 - explicit keyword args read better than a config object
    session: AsyncSession,
    client_id: str,
    scopes: list[str],
    auth_method: str = AUTH_BASIC,
    secret: str | None = None,
    jwks: dict[str, Any] | None = None,
    status: str = "active",
    grant_types: tuple[str, ...] = (GRANT_CLIENT_CREDENTIALS,),
    redirect_uris: tuple[str, ...] = (),
    first_party: bool = False,
    name: str | None = None,
    initiate_login_uri: str | None = None,
    post_logout_redirect_uris: tuple[str, ...] = (),
    backchannel_logout_uri: str | None = None,
    serves: tuple[str, ...] = (),
    mtls_thumbprints: tuple[str, ...] = (),
    tenant_id: str = "default",
) -> models.Client:
    client = models.Client(
        client_id=client_id,
        name=name or client_id,
        client_type="public" if auth_method == AUTH_NONE else "confidential",
        token_endpoint_auth_method=auth_method,
        grant_types=list(grant_types),
        jwks=jwks,
        status=status,
        first_party=first_party,
        initiate_login_uri=initiate_login_uri,
        post_logout_redirect_uris=list(post_logout_redirect_uris),
        backchannel_logout_uri=backchannel_logout_uri,
        audiences_served=list(serves),
        mtls_thumbprints=list(mtls_thumbprints),
        tenant_id=tenant_id,
    )
    session.add(client)
    await session.flush()
    for uri in redirect_uris:
        session.add(models.ClientRedirectUri(client_pk=client.id, uri=uri))
    if secret:
        session.add(models.ClientSecret(client_pk=client.id, secret_hash=hash_secret(secret)))
    rows = (
        await session.execute(select(models.Scope).where(models.Scope.name.in_(scopes)))
    ).scalars()
    for scope in rows:
        session.add(models.ClientScope(client_pk=client.id, scope_id=scope.id))
    await session.flush()
    return client


async def add_user(
    session: AsyncSession, email: str, password: str, name: str = "", tenant_id: str = "default"
) -> models.User:
    user = models.User(
        email=email.lower(),
        display_name=name or email.split("@")[0],
        password_hash=hash_secret(password),
        tenant_id=tenant_id,
    )
    session.add(user)
    await session.flush()
    return user


async def ensure_oidc_resource(session: AsyncSession) -> None:
    """The built-in OIDC scopes live on a resource so clients are granted them like any scope."""
    from idp.services.oidc import OIDC_RESOURCE, OIDC_SCOPES

    existing = (
        await session.execute(
            select(models.Resource).where(models.Resource.identifier == OIDC_RESOURCE)
        )
    ).scalar_one_or_none()
    if existing is not None:
        return
    resource = await add_resource(session, OIDC_RESOURCE, sorted(OIDC_SCOPES))
    for scope in (
        await session.execute(select(models.Scope).where(models.Scope.resource_id == resource.id))
    ).scalars():
        scope.requires_consent = scope.name != "openid"
