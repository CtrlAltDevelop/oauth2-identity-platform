"""Tell the user about a new order through notify-api, using RFC 8693 token exchange."""

import logging

import httpx

from orders_api.config import Settings

log = logging.getLogger(__name__)
EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105  # nosec
TIMEOUT = 5.0


async def notify_order_created(settings: Settings, user_token: str, item: str) -> bool:
    """Best effort: a failed notification never fails the order (it is logged)."""
    if not settings.client_id:
        return False
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            exchanged = await client.post(
                settings.token_url,
                auth=(settings.client_id, settings.client_secret),
                data={
                    "grant_type": EXCHANGE_GRANT,
                    "subject_token": user_token,
                    "subject_token_type": ACCESS_TOKEN_TYPE,
                    "audience": "notify-api",
                    "scope": "notify:send",
                },
            )
            exchanged.raise_for_status()
            sent = await client.post(
                f"{settings.notify_url}/notify",
                headers={"Authorization": f"Bearer {exchanged.json()['access_token']}"},
                json={"message": f"Order received: {item}"},
            )
            sent.raise_for_status()
    except (httpx.HTTPError, KeyError):
        log.warning("order notification failed", exc_info=True)
        return False
    return True
