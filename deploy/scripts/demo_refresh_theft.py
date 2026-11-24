"""Attack/defense demo 1 (spec §22): a stolen refresh token is replayed, the family dies.

Usage: DEMO_EMAIL=... DEMO_PASSWORD=... python deploy/scripts/demo_refresh_theft.py [issuer]
Needs a seeded stack (`make seed`); the user must exist and demo-web must allow refresh_token.
"""

import asyncio
import os
import sys

import httpx
from idp_flow import authorization_code, exchange_code

REDIRECT = "http://localhost:3000/callback"


async def refresh(client: httpx.AsyncClient, token: str) -> httpx.Response:
    return await client.post(
        "/token",
        data={"grant_type": "refresh_token", "client_id": "demo-web", "refresh_token": token},
    )


async def main(issuer: str) -> None:
    async with (
        httpx.AsyncClient(base_url=issuer) as victim,
        httpx.AsyncClient(base_url=issuer) as thief,
    ):
        code, verifier = await authorization_code(
            victim, "demo-web", REDIRECT, "orders:read", "orders-api",
            os.environ["DEMO_EMAIL"], os.environ["DEMO_PASSWORD"],
        )  # fmt: skip
        stolen = (await exchange_code(victim, "demo-web", REDIRECT, code, verifier))[
            "refresh_token"
        ]
        legit = await refresh(victim, stolen)
        print(f"1. victim rotates the token:       {legit.status_code} (new token issued)")  # noqa: T201
        replay = await refresh(thief, stolen)
        print(f"2. thief replays the old token:    {replay.status_code} {replay.json()['error']}")  # noqa: T201
        after = await refresh(victim, legit.json()["refresh_token"])
        print(f"3. victim's new token afterwards:  {after.status_code} (family revoked)")  # noqa: T201


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"))
