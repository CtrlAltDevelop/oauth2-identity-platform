"""Drive the IdP's browser flow with httpx: used by the attack/defense demos (spec §22).

`authorization_code_tokens` logs a user in through the real HTML pages (CSRF included) and
trades the code for tokens, exactly as a browser plus a client would.
"""

import base64
import hashlib
import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

REDIRECT_RE = re.compile(r'<a href="([^"]+)">Continue</a>')


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _csrf(client: httpx.AsyncClient) -> dict[str, str]:
    return {"csrf_token": client.cookies.get("csrf") or ""}


async def _post(client: httpx.AsyncClient, path: str, **fields: str) -> httpx.Response:
    return await client.post(path, data={**_csrf(client), **fields})


async def authorization_code(  # noqa: PLR0913 - the flow's parameters, explicit
    client: httpx.AsyncClient,
    client_id: str,
    redirect_uri: str,
    scope: str,
    resource: str,
    email: str,
    password: str,
    extra: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Returns (code, code_verifier). `client` must be bound to the IdP and keep cookies."""
    verifier, challenge = pkce_pair()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "resource": resource,
            "state": secrets.token_urlsafe(12),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            **(extra or {}),
        }
    )
    await client.get(f"/authorize?{query}")
    await client.get("/login")
    await _post(client, "/login", email=email)
    response = await _post(client, "/login/password", password=password)
    if response.status_code == 303 and response.headers["location"] == "/consent":
        response = await _post(client, "/consent", decision="allow")
    match = REDIRECT_RE.search(response.text)
    if match is None:
        raise RuntimeError(f"login did not reach the client redirect: {response.status_code}")
    redirect = match.group(1).replace("&amp;", "&")
    returned = parse_qs(urlsplit(redirect).query)
    if "code" not in returned:
        raise RuntimeError(f"authorization failed: {returned.get('error', ['unknown'])[0]}")
    return returned["code"][0], verifier


async def follow_authorization(
    client: httpx.AsyncClient, authorize_url: str, email: str, password: str
) -> str:
    """Sign in through the real pages for an authorization URL someone else built, and return the
    callback URL the browser would be sent to (what an RP library wants to be handed)."""
    path = authorize_url.split("://", 1)[-1].split("/", 1)[-1]
    first = await client.get("/" + path)
    if first.status_code in (302, 303) and "/login" not in first.headers.get("location", ""):
        return str(first.headers["location"])  # an error, or an existing session issuing a code
    await client.get("/login")
    await _post(client, "/login", email=email)
    response = await _post(client, "/login/password", password=password)
    if response.status_code == 303 and response.headers["location"] == "/consent":
        response = await _post(client, "/consent", decision="allow")
    match = REDIRECT_RE.search(response.text)
    if match is None:
        raise RuntimeError(f"sign-in did not reach the client redirect: {response.status_code}")
    return match.group(1).replace("&amp;", "&")


async def exchange_code(
    client: httpx.AsyncClient, client_id: str, redirect_uri: str, code: str, verifier: str
) -> dict[str, Any]:
    response = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code": code,
            "code_verifier": verifier,
        },
    )
    response.raise_for_status()
    return dict(response.json())
