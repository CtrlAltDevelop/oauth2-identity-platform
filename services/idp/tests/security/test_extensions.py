"""Optional extensions: mTLS, tenants, JAR/RAR, webhooks, federation, risk, privacy, Vault."""

import base64
import datetime as dt
import hashlib
import json
import os
import re
import time
import urllib.parse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import idp_flow
import pytest
from asgi_lifespan import LifespanManager
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from idp.bootstrap import add_client, add_resource, add_user
from idp.config import Settings
from idp.domain.entities import (
    AUTH_PRIVATE_KEY_JWT,
    AUTH_TLS,
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
)
from idp.infra.crypto.mtls import thumbprint_from_header
from idp.main import create_app
from idp.services.webhooks import deliver_due, verify_signature
from joserfc import jwt
from joserfc.jwk import ECKey, KeySet
from pydantic import SecretStr
from world import EMAIL, PASSWORD, REDIRECT

PWD = "correct-horse-battery"


@asynccontextmanager
async def running(tmp_path: Path, **overrides: Any) -> AsyncIterator[FastAPI]:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer="http://idp.test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'x.db'}",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
        redis_url="",
        webhook_interval=0,
        login_rate_limit_per_minute=100,
        **overrides,
    )
    app = create_app(settings)
    async with LifespanManager(app):
        yield app


def client(app: FastAPI, ip: str = "127.0.0.1", ua: str = "agent-A") -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(ip, 1)),
        base_url="http://idp.test",
        headers={"user-agent": ua},
    )


def make_cert(days: int = 1) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svc")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - dt.timedelta(days=2))
        .not_valid_after(now + dt.timedelta(days=days)).sign(key, hashes.SHA256())
    )  # fmt: skip
    return urllib.parse.quote(cert.public_bytes(serialization.Encoding.PEM).decode())


async def seed(app: FastAPI, **extra: Any) -> None:
    async with app.state.sessionmaker() as db, db.begin():
        await add_resource(db, "orders-api", ["orders:read"])
        await add_client(db, "web", ["orders:read"], auth_method="none",
                         grant_types=(GRANT_AUTHORIZATION_CODE, "refresh_token"),
                         redirect_uris=(REDIRECT,), first_party=True, **extra)  # fmt: skip
        await add_user(db, EMAIL, PWD)


async def test_mtls_pins_the_certificate_and_trusts_only_the_proxy(tmp_path: Path) -> None:
    pem, other = make_cert(), make_cert()
    thumb = thumbprint_from_header(pem)
    assert thumb and thumbprint_from_header(make_cert(days=-1)) is None  # expired is not a cert
    async with running(
        tmp_path, mtls_cert_header="X-Client-Cert", mtls_proxy_ips="127.0.0.1"
    ) as app:
        async with app.state.sessionmaker() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "m", ["orders:read"], auth_method=AUTH_TLS,
                             grant_types=(GRANT_CLIENT_CREDENTIALS,), mtls_thumbprints=(thumb,))  # fmt: skip
        data = {"grant_type": "client_credentials", "client_id": "m", "resource": "orders-api"}
        trusted, untrusted = client(app), client(app, ip="203.0.113.5")

        assert (await trusted.post("/token", data=data)).status_code == 401
        assert (
            await trusted.post("/token", data=data, headers={"X-Client-Cert": other})
        ).status_code == 401
        assert (
            await untrusted.post("/token", data=data, headers={"X-Client-Cert": pem})
        ).status_code == 401
        ok = await trusted.post("/token", data=data, headers={"X-Client-Cert": pem})
        keys = KeySet.import_key_set((await trusted.get("/jwks.json")).json())

        assert ok.status_code == 200
        assert jwt.decode(ok.json()["access_token"], keys).claims["cnf"] == {"x5t#S256": thumb}


async def test_mtls_header_setting_requires_trusted_proxies() -> None:
    with pytest.raises(ValueError, match="MTLS_PROXY_IPS"):
        Settings(_env_file=None, issuer="http://idp.test", database_url="sqlite+aiosqlite://",  # type: ignore[call-arg]
                 redis_url="", master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
                 mtls_cert_header="X-Client-Cert")  # fmt: skip


async def test_users_of_another_tenant_cannot_sign_in(tmp_path: Path) -> None:
    async with running(tmp_path) as app:
        async with app.state.sessionmaker() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "acme-app", ["orders:read"], auth_method="none",
                             grant_types=(GRANT_AUTHORIZATION_CODE,), redirect_uris=(REDIRECT,),
                             first_party=True, tenant_id="acme")  # fmt: skip
            await add_user(db, "u@acme.example.test", PWD, tenant_id="acme")
            await add_user(db, "u@globex.example.test", PWD, tenant_id="globex")
        code, verifier = await idp_flow.authorization_code(
            client(app),
            "acme-app",
            REDIRECT,
            "orders:read",
            "orders-api",
            "u@acme.example.test",
            PWD,
        )
        tokens = await idp_flow.exchange_code(client(app), "acme-app", REDIRECT, code, verifier)
        keys = KeySet.import_key_set((await client(app).get("/jwks.json")).json())

        assert jwt.decode(tokens["access_token"], keys).claims["tenant"] == "acme"
        with pytest.raises(RuntimeError):
            await idp_flow.authorization_code(
                client(app),
                "acme-app",
                REDIRECT,
                "orders:read",
                "orders-api",
                "u@globex.example.test",
                PWD,
            )


async def test_signed_request_objects_and_authorization_details(tmp_path: Path) -> None:
    key = ECKey.generate_key("P-256", parameters={"kid": "k1"})
    async with running(tmp_path, rar_types="payment_initiation") as app:
        async with app.state.sessionmaker() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "bank", ["orders:read"], auth_method=AUTH_PRIVATE_KEY_JWT,
                             jwks={"keys": [key.as_dict(private=False)]},
                             grant_types=(GRANT_AUTHORIZATION_CODE,), redirect_uris=("http://bank.test/cb",),
                             first_party=True)  # fmt: skip
        _, challenge = idp_flow.pkce_pair()
        base = {"iss": "bank", "aud": "http://idp.test", "exp": int(time.time()) + 300,
                "response_type": "code", "client_id": "bank", "redirect_uri": "http://bank.test/cb",
                "scope": "orders:read", "resource": "orders-api", "state": "abcdefgh12",
                "code_challenge": challenge, "code_challenge_method": "S256",
                "authorization_details": [{"type": "payment_initiation", "amount": "20 EUR"}]}  # fmt: skip

        def signed(signer: ECKey = key, **over: Any) -> str:
            return jwt.encode(
                {"alg": "ES256", "kid": "k1"}, {**base, **over}, signer, algorithms=["ES256"]
            )

        c = client(app)
        good = await c.get("/authorize", params={"client_id": "bank", "request": signed()})
        forged = await c.get("/authorize", params={"client_id": "bank",
                             "request": signed(ECKey.generate_key("P-256", parameters={"kid": "k1"}))})  # fmt: skip
        expired = await c.get(
            "/authorize",
            params={"client_id": "bank", "request": signed(exp=int(time.time()) - 600)},
        )
        unknown_type = await c.get("/authorize", params={"client_id": "bank", "request": signed(
            authorization_details=[{"type": "wire_everything"}])})  # fmt: skip
        both = await c.get(
            "/authorize", params={"client_id": "bank", "request": signed(), "request_uri": "urn:x"}
        )

        assert good.status_code == 303 and forged.status_code == 400 and expired.status_code == 400
        assert (
            unknown_type.status_code in (302, 303)
            and "invalid_authorization_details" in unknown_type.headers["location"]
        )
        assert both.status_code == 400


async def test_fapi2_profile_rejects_weak_clients(tmp_path: Path) -> None:
    from idp.services.admin import AdminError, NewClient  # noqa: PLC0415

    async with running(tmp_path) as app:
        from idp.services.admin import AdminService  # noqa: PLC0415

        weak = NewClient(name="x", client_type="confidential", token_endpoint_auth_method="client_secret_basic",
                         grant_types=["authorization_code"], redirect_uris=["https://a.test/cb"],
                         scopes=[], security_profile="fapi2")  # fmt: skip
        async with app.state.sessionmaker() as db, db.begin():
            with pytest.raises(AdminError, match="private_key_jwt or mTLS"):
                await AdminService(db, "t")._validate_new_client(weak)


async def test_webhooks_are_signed_retried_and_never_carry_secrets(tmp_path: Path) -> None:
    import http.server  # noqa: PLC0415
    import threading  # noqa: PLC0415

    got: list[tuple[str, bytes]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            got.append(
                (
                    self.headers["X-IdP-Signature"],
                    self.rfile.read(int(self.headers["content-length"])),
                )
            )
            self.send_response(500 if len(got) == 1 else 200)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        async with running(tmp_path) as app:
            await seed(app)
            from idp.services.webhooks import WebhookService  # noqa: PLC0415

            async with app.state.sessionmaker() as db, db.begin():
                svc = WebhookService(db, app.state.settings.master_key_bytes)
                _, secret = await svc.register(
                    f"http://127.0.0.1:{server.server_port}/h", ["user.created"], "t"
                )
                await svc.emit("user.created", {"user_id": "u1"})
                await svc.emit("session.revoked", {"sid": "s"})  # not subscribed: not queued
            key = app.state.settings.master_key_bytes
            first = await deliver_due(app.state.sessionmaker, key)
            later = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=30)
            retry = await deliver_due(app.state.sessionmaker, key, later)
            nothing = await deliver_due(app.state.sessionmaker, key, later)
    finally:
        server.shutdown()

    signature, body = got[-1]
    assert (first, retry, nothing) == (1, 1, 0) and len(got) == 2
    assert verify_signature(secret.encode(), signature, body)
    assert not verify_signature(secret.encode(), signature, body + b"x")
    assert not verify_signature(b"wrong", signature, body)
    assert json.loads(body)["data"] == {"user_id": "u1"}


async def test_federation_never_adopts_a_local_account_by_email(tmp_path: Path) -> None:
    up = "https://up.example"
    ukey = ECKey.generate_key("P-256", parameters={"kid": "u1"})
    codes: dict[str, dict[str, Any]] = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": up, "authorization_endpoint": up + "/auth",
                                             "token_endpoint": up + "/token", "jwks_uri": up + "/jwks"})  # fmt: skip
        if path == "/jwks":
            return httpx.Response(200, json={"keys": [ukey.as_dict(private=False)]})
        c = codes[urllib.parse.parse_qs(request.content.decode())["code"][0]]
        now = int(time.time())
        claims = {"iss": up, "aud": "idp-client", "sub": c["sub"], "exp": now + 300, "nonce": c["nonce"],
                  "email": c["email"], "email_verified": c.get("verified", True)}  # fmt: skip
        token = jwt.encode({"alg": "ES256", "kid": "u1"}, claims, ukey, algorithms=["ES256"])
        return httpx.Response(200, json={"id_token": token})

    async with running(tmp_path, upstream_issuer=up, upstream_client_id="idp-client",
                       upstream_client_secret=SecretStr("s"), upstream_name="Acme ID") as app:  # fmt: skip
        app.state.upstream_transport = httpx.MockTransport(upstream)
        await seed(app)

        async def hop(**user: Any) -> httpx.Response:
            c = client(app)
            _, challenge = idp_flow.pkce_pair()
            await c.get("/authorize", params={"response_type": "code", "client_id": "web",
                        "redirect_uri": REDIRECT, "scope": "orders:read", "resource": "orders-api",
                        "state": "abcdefgh12", "code_challenge": challenge, "code_challenge_method": "S256"})  # fmt: skip
            assert "Continue with Acme ID" in (await c.get("/login")).text
            start = await c.get("/login/upstream")
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(start.headers["location"]).query)
            codes[f"c{len(codes)}"] = {"nonce": q["nonce"][0], **user}
            return await c.get("/login/upstream/callback",
                               params={"code": f"c{len(codes) - 1}", "state": q["state"][0]})  # fmt: skip

        new = await hop(sub="u-1", email="new@fed.example.test")
        again = await hop(sub="u-1", email="new@fed.example.test")
        taken = await hop(sub="u-2", email=EMAIL)
        unverified = await hop(sub="u-3", email="x@fed.example.test", verified=False)

        assert new.status_code == again.status_code == 200 and "code=" in new.text
        assert taken.status_code == 409 and unverified.status_code == 400


async def test_risk_blocks_a_new_device_after_misses_but_not_a_known_one(tmp_path: Path) -> None:
    async with running(tmp_path) as app:
        await seed(app)

        async def attempt(ua: str, password: str) -> httpx.Response:
            c = client(app, ua=ua)
            _, challenge = idp_flow.pkce_pair()
            await c.get("/authorize", params={"response_type": "code", "client_id": "web",
                        "redirect_uri": REDIRECT, "scope": "orders:read", "resource": "orders-api",
                        "state": "abcdefgh12", "code_challenge": challenge, "code_challenge_method": "S256"})  # fmt: skip
            await c.get("/login")
            csrf = {"csrf_token": c.cookies.get("csrf")}
            await c.post("/login", data={**csrf, "email": EMAIL})
            return await c.post("/login/password", data={**csrf, "password": password})

        assert (await attempt("agent-A", PWD)).status_code == 200  # first device, becomes known
        for _ in range(3):
            await attempt("agent-B", "wrong-password-xx")
        assert (await attempt("agent-B", PWD)).status_code == 401  # new device + misses
        assert (await attempt("agent-A", PWD)).status_code == 200  # known device is fine


async def test_export_and_erasure(tmp_path: Path) -> None:
    async with running(tmp_path) as app:
        await seed(app)
        b = client(app)
        code, verifier = await idp_flow.authorization_code(
            b, "web", REDIRECT, "orders:read", "orders-api", EMAIL, PWD
        )
        tokens = await idp_flow.exchange_code(b, "web", REDIRECT, code, verifier)
        await b.get("/account/login")
        await b.post(
            "/account/login",
            data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PWD},
        )

        export = (await b.get("/account/privacy/export")).json()
        wrong = await b.post(
            "/account/privacy/delete",
            data={"csrf_token": b.cookies.get("csrf"), "password": PWD, "confirm": "no"},
        )
        erased = await b.post(
            "/account/privacy/delete",
            data={"csrf_token": b.cookies.get("csrf"), "password": PWD, "confirm": "DELETE"},
        )
        refresh = await b.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": "web",
                "refresh_token": tokens["refresh_token"],
            },
        )
        relogin = client(app)
        await relogin.get("/account/login")
        again = await relogin.post(
            "/account/login",
            data={"csrf_token": relogin.cookies.get("csrf"), "email": EMAIL, "password": PWD},
        )

        assert export["profile"]["email"] == EMAIL and "activity" in export
        assert "not-confirmed" in wrong.headers["location"] and erased.status_code == 303
        assert refresh.status_code == 400 and again.status_code == 401
        async with app.state.sessionmaker() as db:
            from idp.infra.db import models  # noqa: PLC0415
            from sqlalchemy import select  # noqa: PLC0415

            user = (await db.execute(select(models.User))).scalar_one()
            assert (
                user.status == "deleted" and user.password_hash is None and EMAIL not in user.email
            )


def vault_mock(versions: dict[int, ec.EllipticCurvePrivateKey]) -> httpx.MockTransport:
    def pem(k: ec.EllipticCurvePrivateKey) -> str:
        return (
            k.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode()
        )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Vault-Token"] == "root"
        path = request.url.path
        if path.endswith("/keys/k") and request.method == "GET":
            return httpx.Response(200, json={"data": {"type": "ecdsa-p256", "latest_version": max(versions),
                                  "keys": {str(v): {"public_key": pem(k)} for v, k in versions.items()}}})  # fmt: skip
        if path.endswith("/keys/k/rotate"):
            versions[max(versions) + 1] = ec.generate_private_key(ec.SECP256R1())
            return httpx.Response(200, json={"data": {}})
        body = json.loads(request.content)
        r, s = decode_dss_signature(
            versions[body["key_version"]].sign(
                base64.b64decode(body["input"]), ec.ECDSA(hashes.SHA256())
            )
        )
        raw = (
            base64.urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
            .rstrip(b"=")
            .decode()
        )
        return httpx.Response(
            200, json={"data": {"signature": f"vault:v{body['key_version']}:{raw}"}}
        )

    return httpx.MockTransport(handler)


async def test_vault_keystore_end_to_end(tmp_path: Path) -> None:
    versions = {1: ec.generate_private_key(ec.SECP256R1())}
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer="http://idp.test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'v.db'}",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
        redis_url="", webhook_interval=0, keystore="vault",
        vault_addr="http://vault.test", vault_token=SecretStr("root"), vault_key="k",
    )  # fmt: skip
    app = create_app(settings)
    app.state.vault_transport = vault_mock(versions)
    async with LifespanManager(app):
        async with app.state.sessionmaker() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "svc", ["orders:read"], secret="s3")
        c = client(app)
        jwks = (await c.get("/jwks.json")).json()
        token = (
            await c.post(
                "/token",
                auth=("svc", "s3"),
                data={"grant_type": "client_credentials", "resource": "orders-api"},
            )
        ).json()["access_token"]
        assert [k["kid"] for k in jwks["keys"]] == ["vault-k-v1"]
        assert jwt.decode(token, KeySet.import_key_set(jwks)).header["kid"] == "vault-k-v1"

        from idp.api.deps import key_service  # noqa: PLC0415
        from starlette.requests import Request  # noqa: PLC0415

        async with app.state.sessionmaker() as db, db.begin():
            rotated = await key_service(
                Request({"type": "http", "app": app, "headers": []}), db
            ).rotate()
        jwks2 = (await c.get("/jwks.json")).json()
        token2 = (
            await c.post(
                "/token",
                auth=("svc", "s3"),
                data={"grant_type": "client_credentials", "resource": "orders-api"},
            )
        ).json()["access_token"]
        keys2 = KeySet.import_key_set(jwks2)

        assert rotated.kid == "vault-k-v2" and len(jwks2["keys"]) == 2
        assert jwt.decode(token2, keys2).header["kid"] == "vault-k-v2" and jwt.decode(token, keys2)
        async with app.state.sessionmaker() as db:
            from idp.infra.db import models  # noqa: PLC0415
            from sqlalchemy import select  # noqa: PLC0415

            rows = (await db.execute(select(models.SigningKeyRow))).scalars().all()
            assert all(not r.private_key_enc for r in rows)  # nothing sensitive stored locally


async def test_vault_keystore_setting_needs_an_address_and_token() -> None:
    with pytest.raises(ValueError, match="VAULT"):
        Settings(_env_file=None, issuer="http://idp.test", database_url="sqlite+aiosqlite://",  # type: ignore[call-arg]
                 redis_url="", master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
                 keystore="vault")  # fmt: skip


_ = (re, hashlib, PASSWORD)
