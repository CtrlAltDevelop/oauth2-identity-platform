"""Device flow (RFC 8628) CLI: show a code, wait for browser approval, call orders-api."""

import os
import sys
import time

import httpx

ISSUER = os.environ.get("DEMO_ISSUER", "http://localhost:8000")
ORDERS = os.environ.get("DEMO_ORDERS_URL", "http://localhost:8001")
CLIENT_ID = os.environ.get("DEMO_CLIENT_ID", "demo-cli")
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
SLOW_DOWN_STEP = 5


def say(text: str) -> None:
    sys.stdout.write(text + "\n")


def poll(client: httpx.Client, device: dict[str, object]) -> dict[str, object]:
    interval = int(str(device["interval"]))
    deadline = time.monotonic() + int(str(device["expires_in"]))
    while time.monotonic() < deadline:
        time.sleep(interval)
        response = client.post(
            f"{ISSUER}/token",
            data={
                "grant_type": DEVICE_GRANT,
                "device_code": device["device_code"],
                "client_id": CLIENT_ID,
            },
        )
        body: dict[str, object] = response.json()
        if response.status_code == 200:
            return body
        error = body.get("error")
        if error == "slow_down":
            interval += SLOW_DOWN_STEP
        elif error != "authorization_pending":
            raise SystemExit(f"Sign-in failed: {error}")
    raise SystemExit("The code expired before it was approved.")


def main() -> None:
    with httpx.Client(timeout=10) as client:
        device = client.post(
            f"{ISSUER}/device_authorization",
            data={"client_id": CLIENT_ID, "scope": "orders:read", "resource": "orders-api"},
        ).json()
        if "device_code" not in device:
            raise SystemExit(f"Could not start sign-in: {device.get('error')}")
        say(f"Open {device['verification_uri']} and enter the code: {device['user_code']}")
        say(f"(or open {device['verification_uri_complete']})")
        tokens = poll(client, device)
        say("Signed in. Calling orders-api...")
        orders = client.get(
            f"{ORDERS}/orders", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        )
        say(f"GET /orders -> {orders.status_code} {orders.text}")


if __name__ == "__main__":
    main()
