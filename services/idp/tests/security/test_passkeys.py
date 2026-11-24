"""WebAuthn passkeys against a software authenticator (no browser, no hardware)."""

import base64
import hashlib
import json
import os
import re
from typing import Any

import cbor2
import httpx
import idp_flow
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from world import EMAIL, PASSWORD, REDIRECT, World

ORIGIN = "http://idp.test"
RP_ID = "idp.test"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class SoftAuthenticator:
    """Just enough of a platform authenticator: one ES256 credential, `none` attestation."""

    def __init__(self) -> None:
        self.key: EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.rp_hash = hashlib.sha256(RP_ID.encode()).digest()
        self.count = 0

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN}).encode()

    def register(self, challenge: str) -> dict[str, Any]:
        numbers = self.key.public_key().public_numbers()
        cose = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )
        auth_data = (
            self.rp_hash + bytes([0x45]) + (0).to_bytes(4, "big") + bytes(16)
            + len(self.credential_id).to_bytes(2, "big") + self.credential_id + cose
        )  # fmt: skip
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {"id": b64(self.credential_id), "rawId": b64(self.credential_id), "type": "public-key",
                "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(self._client_data("webauthn.create", challenge)),
                             "attestationObject": b64(attestation), "transports": ["internal"]}}  # fmt: skip

    def assert_(
        self, challenge: str, user_handle: bytes | None = None, tamper: bool = False
    ) -> dict[str, Any]:
        self.count += 1
        client_data = self._client_data("webauthn.get", challenge)
        auth_data = self.rp_hash + bytes([0x05]) + self.count.to_bytes(4, "big")
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        if tamper:
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        return {"id": b64(self.credential_id), "rawId": b64(self.credential_id), "type": "public-key",
                "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(client_data), "authenticatorData": b64(auth_data),
                             "signature": b64(signature),
                             "userHandle": b64(user_handle) if user_handle else None}}  # fmt: skip


def hdr(b: httpx.AsyncClient) -> dict[str, str]:
    return {"X-CSRF-Token": b.cookies.get("csrf") or ""}


async def register_passkey(world: World) -> tuple[SoftAuthenticator, httpx.AsyncClient]:
    b = world.http()
    await b.get("/account/login")
    await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    options = (await b.post("/account/passkeys/options", headers=hdr(b))).json()
    device = SoftAuthenticator()
    done = await b.post("/account/passkeys/register", headers=hdr(b),
                        json={"name": "Laptop", "credential": device.register(options["challenge"])})  # fmt: skip
    assert done.status_code == 200, done.text
    return device, b


async def test_registration_lists_the_passkey_and_removal_needs_the_password(world: World) -> None:
    _, b = await register_passkey(world)
    page = await b.get("/account/security")
    pk = re.search(r"/account/passkeys/([0-9a-f-]{36})/delete", page.text).group(1)  # type: ignore[union-attr]

    wrong = await b.post(
        f"/account/passkeys/{pk}/delete",
        data={"csrf_token": b.cookies.get("csrf"), "password": "nope-nope-nope-1"},
    )
    right = await b.post(
        f"/account/passkeys/{pk}/delete",
        data={"csrf_token": b.cookies.get("csrf"), "password": PASSWORD},
    )

    assert "Laptop" in page.text and wrong.headers["location"].endswith("wrong-password")
    assert right.headers["location"].endswith("passkey-removed")


async def test_registration_refuses_a_wrong_challenge_and_a_missing_csrf_header(
    world: World,
) -> None:
    b = world.http()
    await b.get("/account/login")
    await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    await b.post("/account/passkeys/options", headers=hdr(b))
    device = SoftAuthenticator()

    forged = await b.post("/account/passkeys/register", headers=hdr(b),
                          json={"credential": device.register(b64(b"not-the-challenge"))})  # fmt: skip
    no_csrf = await b.post("/account/passkeys/options")

    assert forged.status_code == 400 and no_csrf.status_code == 403


async def second_factor_login(world: World, device: SoftAuthenticator, **kw: Any) -> httpx.Response:
    b = world.http()
    await b.get("/account/login")
    step = await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    assert step.headers["location"] == "/login/mfa"
    options = (await b.post("/login/passkey/options", headers=hdr(b))).json()
    assert options["allowCredentials"]  # second factor: the user is known, so their keys are listed
    return await b.post(
        "/login/passkey/verify", headers=hdr(b), json=device.assert_(options["challenge"], **kw)
    )


async def test_a_passkey_completes_the_second_step(world: World) -> None:
    device, _ = await register_passkey(world)

    ok = await second_factor_login(world, device)
    bad = await second_factor_login(world, device, tamper=True)

    assert ok.status_code == 200 and ok.json() == {"next": "/account/security"}
    assert bad.status_code == 401


async def test_passkey_signs_in_without_a_password_and_leaks_nothing_to_strangers(
    world: World,
) -> None:
    device, owner = await register_passkey(world)
    page = await owner.get("/account/security")
    assert "Laptop" in page.text
    async with world.app.state.sessionmaker() as db:
        from idp.infra.db.repos_auth import UserRepository  # noqa: PLC0415

        user = await UserRepository(db).get_by_email(EMAIL)
        assert user is not None

    b = world.http()
    _, challenge = idp_flow.pkce_pair()
    await b.get("/authorize", params={"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT,
                "scope": "orders:read", "resource": "orders-api", "state": "abcdefgh12",
                "code_challenge": challenge, "code_challenge_method": "S256"})  # fmt: skip
    await b.get("/login")
    await b.post("/login", data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL})
    options = (await b.post("/login/passkey/options", headers=hdr(b))).json()
    done = await b.post(
        "/login/passkey/verify",
        headers=hdr(b),
        json=device.assert_(options["challenge"], user_handle=user.id.bytes),
    )
    again = await b.post(
        "/login/passkey/verify",
        headers=hdr(b),
        json=device.assert_(options["challenge"], user_handle=user.id.bytes),
    )
    final = await b.get("/login/continue")

    assert (
        options["allowCredentials"] == []
    )  # the same answer for everyone: no "has passkeys" oracle
    assert done.status_code == 200 and done.json() == {"next": "/login/continue"}
    assert again.status_code == 401  # a challenge works once
    assert final.status_code == 302 and "code=" in final.headers["location"]


async def test_passkey_endpoints_need_a_csrf_header(world: World) -> None:
    b = world.http()
    await b.get("/login")

    assert (await b.post("/login/passkey/options")).status_code == 403
    assert (await b.post("/login/passkey/verify", json={})).status_code == 403
