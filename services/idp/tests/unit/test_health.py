import httpx


async def test_healthz_returns_ok(idp: httpx.AsyncClient) -> None:
    response = await idp.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
