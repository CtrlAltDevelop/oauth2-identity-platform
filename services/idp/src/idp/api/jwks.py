from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import get_session, key_service

router = APIRouter()
JWKS_MAX_AGE = 600  # seconds; Resource Servers cache for the same time (spec §8.5)


@router.get("/jwks.json")
async def jwks(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    body = await key_service(request, session).jwks()
    return JSONResponse(body, headers={"Cache-Control": f"public, max-age={JWKS_MAX_AGE}"})
