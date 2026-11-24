"""Constants and helpers shared by the browser tests."""

import base64
import hashlib
import secrets
import socket
from urllib.parse import urlencode

from idp.bootstrap import add_client, add_resource, add_user, ensure_oidc_resource
from idp.domain.entities import AUTH_NONE, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN
from idp.infra.db.session import create_all, create_engine, create_sessionmaker

EMAIL = "alice@example.test"
PASSWORD = "correct-horse-battery"
PARTNER_CB = "http://partner.test/cb"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def seed(database_url: str) -> None:
    engine = create_engine(database_url)
    await create_all(engine)
    async with create_sessionmaker(engine)() as db, db.begin():
        await ensure_oidc_resource(db)  # the app does this at startup; clients link to these scopes
        await add_resource(db, "orders-api", ["orders:read"])
        await add_client(
            db, "partner", ["orders:read"], auth_method=AUTH_NONE,
            grant_types=(GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN), redirect_uris=(PARTNER_CB,),
            name="Partner <img src=x onerror=\"window.__xss=1\">", first_party=False,
        )  # fmt: skip
        await add_user(db, EMAIL, PASSWORD)
        await add_client(
            db, "rp-test", ["openid", "profile", "email"], auth_method=AUTH_NONE,
            grant_types=(GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN),
            redirect_uris=("http://localhost:9999/cb",), first_party=True, name="Independent RP",
        )  # fmt: skip
        await add_client(
            db, "sdk-svc", ["orders:read"], secret="sdk-test-secret"
        )  # for the SDK tests
        admin_scopes = [
            "idp:admin:read",
            "idp:admin:clients",
            "idp:admin:keys",
            "idp:admin:users",
            "idp:admin:approve",
        ]
        await add_resource(db, "idp-admin", admin_scopes)
        await add_client(
            db,
            "fuzz-admin",
            admin_scopes,
            secret="fuzz-admin-secret",
            grant_types=("client_credentials",),
        )
    await engine.dispose()


def authorize_url(server: str, scope: str = "orders:read") -> str:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    query = urlencode({"response_type": "code", "client_id": "partner", "redirect_uri": PARTNER_CB,
                       "scope": scope, "resource": "orders-api", "state": "abcdefgh12",
                       "code_challenge": challenge, "code_challenge_method": "S256"})  # fmt: skip
    return f"{server}/authorize?{query}"


def seed_in_subprocess(database_url: str) -> None:
    """Seed from a fresh interpreter: the Playwright session keeps an event loop running in this one."""
    import subprocess  # noqa: PLC0415
    import sys  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    here = str(Path(__file__).parent)
    code = f"import asyncio; from browser_support import seed; asyncio.run(seed({database_url!r}))"
    subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        env={**__import__("os").environ, "PYTHONPATH": here},
    )  # noqa: S603
