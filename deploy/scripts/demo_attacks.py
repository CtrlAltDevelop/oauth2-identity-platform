"""Attack/defense demos D1 and D2 (spec §22): token theft and replay, with and without DPoP.

Usage: DEMO_SERVICE_SECRET=... python deploy/scripts/demo_attacks.py [1|2] [issuer] [orders-url]
Needs the stack running and seeded (`make up && make seed`, or `make lite`); the service
secret is the one `seed.py` printed for `demo-service`.
"""

import asyncio
import base64
import hashlib
import os
import secrets
import sys
import time
from collections.abc import Awaitable

import httpx
from joserfc import jwt
from joserfc.jwk import ECKey

ISSUER = os.environ.get("DEMO_ISSUER", "http://localhost:8000")
ORDERS = os.environ.get("DEMO_ORDERS_URL", "http://localhost:8001")


def proof(
    key: ECKey, method: str, url: str, nonce: str | None = None, token: str | None = None
) -> str:
    claims = {"jti": secrets.token_urlsafe(8), "htm": method, "htu": url, "iat": int(time.time())}
    if nonce:
        claims["nonce"] = nonce
    if token:
        digest = hashlib.sha256(token.encode()).digest()
        claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False)}
    return jwt.encode(header, claims, key, algorithms=["ES256"])


async def get_token(client: httpx.AsyncClient, key: ECKey | None) -> dict[str, str]:
    data = {"grant_type": "client_credentials", "resource": "orders-api", "scope": "orders:read"}
    auth = ("demo-service", os.environ["DEMO_SERVICE_SECRET"])
    url = f"{ISSUER}/token"
    if key is None:
        return dict((await client.post(url, data=data, auth=auth)).json())
    first = await client.post(url, data=data, auth=auth, headers={"DPoP": proof(key, "POST", url)})
    nonce = first.headers["dpop-nonce"]  # the server asks for its nonce once
    headers = {"DPoP": proof(key, "POST", url, nonce)}
    return dict((await client.post(url, data=data, auth=auth, headers=headers)).json())


async def call(client: httpx.AsyncClient, scheme: str, token: str, dpop: str | None = None) -> int:
    headers = {"Authorization": f"{scheme} {token}", **({"DPoP": dpop} if dpop else {})}
    return (await client.get(f"{ORDERS}/orders", headers=headers)).status_code


async def show(label: str, status: Awaitable[int]) -> None:
    sys.stdout.write(f"  {label:.<44} {await status}\n")


async def d1_token_theft() -> None:
    owner, thief = ECKey.generate_key("P-256"), ECKey.generate_key("P-256")
    async with httpx.AsyncClient() as client:
        bearer = (await get_token(client, None))["access_token"]
        bound = (await get_token(client, owner))["access_token"]
        url = f"{ORDERS}/orders"
        sys.stdout.write("WITHOUT defense (plain Bearer token, stolen):\n")
        await show("attacker calls orders-api", call(client, "Bearer", bearer))
        sys.stdout.write("WITH DPoP (token bound to the owner's key, stolen):\n")
        await show("attacker, token as Bearer", call(client, "Bearer", bound))
        forged = proof(thief, "GET", url, token=bound)
        await show("attacker, proof from another key", call(client, "DPoP", bound, forged))
        genuine = proof(owner, "GET", url, token=bound)
        await show("owner, proof from the bound key", call(client, "DPoP", bound, genuine))


async def d2_replay() -> None:
    owner = ECKey.generate_key("P-256")
    async with httpx.AsyncClient() as client:
        bound = (await get_token(client, owner))["access_token"]
        captured = proof(owner, "GET", f"{ORDERS}/orders", token=bound)
        sys.stdout.write("A proof is valid for ONE request (its jti is remembered):\n")
        await show("first use", call(client, "DPoP", bound, captured))
        await show("attacker replays the captured proof", call(client, "DPoP", bound, captured))


if __name__ == "__main__":
    scenario = sys.argv[1] if len(sys.argv) > 1 else "1"
    asyncio.run({"1": d1_token_theft, "2": d2_replay}[scenario]())
