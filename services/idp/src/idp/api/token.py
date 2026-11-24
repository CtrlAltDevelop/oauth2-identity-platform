from ipaddress import ip_address, ip_network
from typing import Annotated
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import (
    client_authenticator,
    exchange_service,
    get_session,
    revocation_service,
    token_service,
)
from idp.domain.entities import (
    AUTH_TLS,
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
    Client,
)
from idp.domain.errors import (
    InvalidClient,
    InvalidDpopProof,
    InvalidRequest,
    RateLimited,
    UnsupportedGrantType,
)
from idp.infra.crypto.mtls import thumbprint_from_header
from idp.services.client_auth import ClientCredentials, presented_client_id
from idp.services.dpop import token_request_jkt

router = APIRouter()
MAX_BODY_BYTES = 16 * 1024
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
RATE_WINDOW_SECONDS = 60


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise InvalidRequest("Request body too large")
    body = bytearray()
    async for chunk in request.stream():  # cap while streaming: chunked bodies have no length
        body.extend(chunk)
        if len(body) > MAX_BODY_BYTES:
            raise InvalidRequest("Request body too large")
    return bytes(body)


async def _read_form(request: Request) -> dict[str, str]:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != FORM_CONTENT_TYPE:
        raise InvalidRequest("Content-Type must be application/x-www-form-urlencoded")
    body = await _read_body(request)
    try:
        parsed = parse_qs(body.decode(), keep_blank_values=True, strict_parsing=bool(body))
    except (UnicodeDecodeError, ValueError) as exc:
        raise InvalidRequest("Malformed request body") from exc
    if any(len(values) > 1 for values in parsed.values()):
        raise InvalidRequest("Parameters must not repeat")  # RFC 6749 §3.1
    return {name: values[0] for name, values in parsed.items()}


async def _enforce_rate_limit(request: Request, creds: ClientCredentials) -> None:
    """Runs before any Argon2 work. Per IP, and per IP + presented client (spec §13.5)."""
    state = request.app.state
    ip = request.client.host if request.client else "unknown"
    # ponytail: behind a proxy this is the proxy's address until uvicorn --proxy-headers is set.
    allowed = await state.rate_limiter.allow(
        f"token:ip:{ip}", state.settings.token_rate_limit_per_ip, RATE_WINDOW_SECONDS
    ) and await state.rate_limiter.allow(
        f"token:client:{ip}:{presented_client_id(creds)}",
        state.settings.token_rate_limit_per_client,
        RATE_WINDOW_SECONDS,
    )
    if not allowed:
        raise RateLimited(
            "Too many requests",
            headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
            reason="rate_limited",
        )


SUPPORTED_GRANTS = (
    GRANT_CLIENT_CREDENTIALS,
    GRANT_AUTHORIZATION_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
    GRANT_DEVICE_CODE,
)


def request_cert_thumbprint(request: Request) -> str | None:
    """The forwarded client certificate's thumbprint, only if a trusted proxy sent it."""
    settings = request.app.state.settings
    if not settings.mtls_cert_header or not request.client:
        return None
    try:
        trusted = any(
            ip_address(request.client.host) in ip_network(n.strip(), strict=False)
            for n in settings.mtls_proxy_ips.split(",")
            if n.strip()
        )
    except ValueError:
        return None
    if not trusted:
        return None  # a header from anywhere else is just a claim
    return thumbprint_from_header(request.headers.get(settings.mtls_cert_header))


async def _authenticated_client(
    request: Request, session: AsyncSession, form: dict[str, str]
) -> Client:
    creds = ClientCredentials(
        cert_thumbprint=request_cert_thumbprint(request),
        authorization_header=request.headers.get("authorization"),
        assertion=form.get("client_assertion"),
        assertion_type=form.get("client_assertion_type"),
        client_id=form.get("client_id"),
    )
    await _enforce_rate_limit(request, creds)
    return await client_authenticator(request, session).authenticate(creds)


@router.post("/revoke")
async def revoke(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    form = await _read_form(request)
    client = await _authenticated_client(request, session, form)
    token_value = form.get("token")
    if not token_value:
        raise InvalidRequest("token is required")
    await revocation_service(request, session).revoke(client, token_value)
    return JSONResponse({}, headers=NO_STORE)  # RFC 7009 §2.2: 200 whether or not it existed


@router.post("/introspect")
async def introspect(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    form = await _read_form(request)
    client = await _authenticated_client(request, session, form)
    if client.is_public:
        raise InvalidClient("Client authentication failed", reason="public_client_introspect")
    token_value = form.get("token")
    if not token_value:
        raise InvalidRequest("token is required")
    result = await revocation_service(request, session).introspect(client, token_value)
    return JSONResponse(result, headers=NO_STORE)


@router.post("/token")
async def token(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    form = await _read_form(request)
    grant_type = form.get("grant_type")
    client = await _authenticated_client(request, session, form)
    if grant_type not in SUPPORTED_GRANTS:
        raise UnsupportedGrantType("Grant type is not supported")
    state = request.app.state
    jkt = await token_request_jkt(
        request.headers.getlist("dpop"),
        state.settings.token_endpoint_url,
        state.jti_store.claim,
        state.nonces,
    )
    if client.require_dpop and jkt is None:
        raise InvalidDpopProof("This client must send a DPoP proof", reason="dpop_required")
    service = token_service(request, session)
    cert = request_cert_thumbprint(request) if client.auth_method == AUTH_TLS else None
    if grant_type == GRANT_TOKEN_EXCHANGE:
        response = await exchange_service(request, session).exchange(client, form, jkt, cert)
    elif grant_type == GRANT_DEVICE_CODE:
        response = await service.device_code(client, form.get("device_code"), jkt)
    elif grant_type == GRANT_REFRESH_TOKEN:
        response = await service.refresh_token(
            client, form.get("refresh_token"), form.get("scope"), jkt
        )
    elif grant_type == GRANT_AUTHORIZATION_CODE:
        response = await service.authorization_code(
            client, form.get("code"), form.get("redirect_uri"), form.get("code_verifier"), jkt
        )
    else:
        response = await service.client_credentials(
            client, form.get("scope"), form.get("resource"), jkt, cert
        )
    headers = {**NO_STORE, **({"DPoP-Nonce": state.nonces.current()} if jkt else {})}
    return JSONResponse(response.as_json(), headers=headers)
