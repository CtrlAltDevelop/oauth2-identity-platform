"""Pushed Authorization Requests (RFC 9126): POST /par."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import authorize_service, get_session
from idp.api.token import NO_STORE, _authenticated_client, _read_form

router = APIRouter()


@router.post("/par")
async def pushed_authorization_request(
    request: Request, session: Annotated[AsyncSession, Depends(get_session)]
) -> JSONResponse:
    form = await _read_form(request)
    client = await _authenticated_client(request, session, form)
    # client authentication belongs to the push; only these parameters become the request
    params = {k: v for k, v in form.items() if not k.startswith("client_assertion")}
    params.pop("client_secret", None)
    request_uri, expires_in = await authorize_service(request, session).push(client, params)
    return JSONResponse(
        {"request_uri": request_uri, "expires_in": expires_in}, status_code=201, headers=NO_STORE
    )
