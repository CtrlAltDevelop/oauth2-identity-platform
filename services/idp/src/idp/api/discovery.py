"""Authorization Server Metadata (RFC 8414) and OpenID Provider Configuration (Core §4)."""

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()
METADATA_MAX_AGE = 3600
CACHE = {"Cache-Control": f"public, max-age={METADATA_MAX_AGE}"}
ACRS = ["urn:idp:acr:pwd", "urn:idp:acr:mfa"]


def _oauth_metadata(issuer: str, rar_types: str = "") -> dict[str, Any]:
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "revocation_endpoint": f"{issuer}/revoke",
        "introspection_endpoint": f"{issuer}/introspect",
        "revocation_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "private_key_jwt",
            "none",
        ],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
        "pushed_authorization_request_endpoint": f"{issuer}/par",
        "require_pushed_authorization_requests": False,
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        "jwks_uri": f"{issuer}/jwks.json",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "device_authorization_endpoint": f"{issuer}/device_authorization",
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "private_key_jwt",
            "tls_client_auth",
            "none",
        ],
        "tls_client_certificate_bound_access_tokens": True,
        "token_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256"],
        "authorization_response_iss_parameter_supported": True,
        "request_parameter_supported": True,
        "request_object_signing_alg_values_supported": ["ES256", "RS256"],
        "authorization_details_types_supported": sorted(
            t for t in rar_types.split(",") if t.strip()
        ),
    }


@router.get("/.well-known/oauth-authorization-server")
async def metadata(request: Request) -> JSONResponse:
    return JSONResponse(
        _oauth_metadata(request.app.state.settings.issuer, request.app.state.settings.rar_types),
        headers=CACHE,
    )


@router.get("/.well-known/openid-configuration")
async def openid_configuration(request: Request) -> JSONResponse:
    issuer = request.app.state.settings.issuer
    body = {
        **_oauth_metadata(issuer, request.app.state.settings.rar_types),
        "userinfo_endpoint": f"{issuer}/userinfo",
        "registration_endpoint": f"{issuer}/oidc/register",
        "end_session_endpoint": f"{issuer}/logout",
        "backchannel_logout_supported": True,
        "backchannel_logout_session_supported": True,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256", "RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "sid",
            "acr",
            "amr",
            "name",
            "email",
            "email_verified",
        ],  # fmt: skip
        "acr_values_supported": ACRS,
        "prompt_values_supported": ["none", "login", "consent"],
        "claim_types_supported": ["normal"],
    }
    return JSONResponse(body, headers=CACHE)
