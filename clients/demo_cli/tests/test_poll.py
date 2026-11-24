import time

import httpx
import pytest
from demo_cli import main as cli


class FakeIdp:
    def __init__(self, answers: list[tuple[int, dict[str, object]]]) -> None:
        self.answers = answers
        self.calls = 0

    def post(self, url: str, data: dict[str, str]) -> httpx.Response:
        status, body = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        assert data["grant_type"] == cli.DEVICE_GRANT and data["device_code"] == "dc"
        return httpx.Response(status, json=body)


DEVICE: dict[str, object] = {"device_code": "dc", "interval": 5, "expires_in": 600}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", slept.append)
    return slept


def test_polls_through_pending_and_slow_down_until_tokens(no_sleep: list[float]) -> None:
    idp = FakeIdp([(400, {"error": "authorization_pending"}), (400, {"error": "slow_down"}),
                   (200, {"access_token": "at"})])  # fmt: skip

    tokens = cli.poll(idp, DEVICE)  # type: ignore[arg-type]

    assert tokens == {"access_token": "at"} and no_sleep == [
        5,
        5,
        10,
    ]  # slow_down adds 5 s for good


@pytest.mark.parametrize("error", ["access_denied", "expired_token", "invalid_grant"])
def test_a_refusal_stops_the_cli(error: str) -> None:
    with pytest.raises(SystemExit, match=error):
        cli.poll(FakeIdp([(400, {"error": error})]), DEVICE)  # type: ignore[arg-type]


def test_gives_up_when_the_code_expires(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter([0.0, 0.0, 1000.0, 1000.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))

    with pytest.raises(SystemExit, match="expired"):
        cli.poll(FakeIdp([(400, {"error": "authorization_pending"})]), {**DEVICE, "expires_in": 10})  # type: ignore[arg-type]
