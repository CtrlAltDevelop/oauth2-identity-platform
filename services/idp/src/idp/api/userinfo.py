"""OIDC UserInfo endpoint (Core §5.3)."""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from resource_guard.dpop import DpopError, verify_proof
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import get_session
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repositories import KeyRepository
from idp.infra.denylist import client_key, jti_key, sid_key
from idp.services.oidc import user_claims
from idp.services.revocation import AccessTokenDecoder

router = APIRouter()
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _invalid(error: str = "invalid_token") -> JSONResponse:
    challenge = "Bearer" if error == "none" else f'Bearer error="{error}"'
    status = 401 if error in ("none", "invalid_token") else 403
    return JSONResponse(
        {"error": error}, status_code=status, headers={**NO_STORE, "WWW-Authenticate": challenge}
    )


async def userinfo(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    scheme = scheme.lower()
    if scheme not in ("bearer", "dpop") or not token:
        return _invalid("none")
    state = request.app.state
    decoder = AccessTokenDecoder(KeyRepository(session), state.settings.issuer)
    claims = await decoder.decode(token.strip())
    if claims is None or claims.get("sub_type") != "user":
        return _invalid()
    if not await _binding_ok(request, claims, scheme, token.strip()):
        return _invalid()
    if (
        await state.denylist.is_denied(jti_key(str(claims["jti"])))
        or await state.denylist.is_denied(client_key(str(claims["client_id"])))
        or (claims.get("sid") and await state.denylist.is_denied(sid_key(str(claims["sid"]))))
    ):
        return _invalid()
    scopes = frozenset(str(claims.get("scope", "")).split())
    if "openid" not in scopes:
        return _invalid("insufficient_scope")
    try:
        user = await UserRepository(session).get_by_id(UUID(str(claims["sub"])))
    except ValueError:
        return _invalid()
    if user is None or not user.is_active:
        return _invalid()
    return JSONResponse(user_claims(user, scopes), headers=NO_STORE)


async def _binding_ok(request: Request, claims: dict[str, Any], scheme: str, token: str) -> bool:
    """A DPoP-bound token needs its proof here too (RFC 9449 §7); an unbound one never does."""
    cnf = claims.get("cnf")
    if cnf is None:
        return scheme == "bearer"
    proofs = request.headers.getlist("dpop")
    jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
    if scheme != "dpop" or len(proofs) != 1 or not isinstance(jkt, str):
        return False
    url = f"{request.app.state.settings.issuer}/userinfo"
    try:
        await verify_proof(
            proofs[0],
            request.method,
            url,
            request.app.state.jti_store.claim,
            access_token=token,
            expected_jkt=jkt,
        )
    except DpopError:
        return False
    return True


# GET and POST are both required by OIDC Core §5.3.1; two names keep OpenAPI operation ids unique
router.add_api_route("/userinfo", userinfo, methods=["GET"], name="userinfo_get")
router.add_api_route("/userinfo", userinfo, methods=["POST"], name="userinfo_post")
