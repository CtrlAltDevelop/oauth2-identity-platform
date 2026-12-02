"""mTLS (RFC 8705) end to end through a REAL TLS terminator: nginx verifies the client
certificate against a CA and forwards it in a header; the IdP and orders-api trust that header
only from the proxy. Real handshakes, real certificates, real processes."""

import base64
import datetime as dt
import hashlib
import os
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from testcontainers.core.container import DockerContainer
from testcontainers.core.waiting_utils import wait_for_logs

pytestmark = pytest.mark.integration
PRIVATE_NETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("0.0.0.0", 0))  # noqa: S104 - the container must reach it
        return int(s.getsockname()[1])


def make_key_and_cert(name: str, issuer: tuple[ec.EllipticCurvePrivateKey, x509.Name] | None = None,
                      ca: bool = False, san: str | None = None) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:  # fmt: skip
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer_key, issuer_name = issuer or (key, subject)
    now = dt.datetime.now(dt.UTC)
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), critical=False)
    )  # fmt: skip
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    return key, builder.sign(signer_key, hashes.SHA256())


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def thumbprint(cert: x509.Certificate) -> str:
    digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def wait_http(url: str) -> None:
    for _ in range(100):
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise RuntimeError(f"{url} did not start")


@pytest.fixture(scope="module")
def mtls_world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, object]]:
    tmp: Path = tmp_path_factory.mktemp("mtls")
    ca_key, ca = make_key_and_cert("test-ca", ca=True)
    _, server = make_key_and_cert("localhost", (ca_key, ca.subject), san="localhost")
    server_key = ec.generate_private_key(ec.SECP256R1())  # replaced below: need the matching key
    server_key, server = _server_pair(ca_key, ca)
    client_key, client = make_key_and_cert("svc-client", (ca_key, ca.subject))
    rogue_key, rogue = make_key_and_cert(
        "rogue", (ca_key, ca.subject)
    )  # valid CA-signed, not pinned
    for name, data in {
        "ca.pem": pem(ca),
        "server.pem": pem(server),
        "server.key": key_pem(server_key),
    }.items():
        (tmp / name).write_bytes(data)
    idp_port, orders_port = free_port(), free_port()
    (tmp / "nginx.conf").write_text(f"""
error_log /dev/stderr notice;
events {{}}
http {{
  server {{
    listen 8443 ssl;
    ssl_certificate /certs/server.pem; ssl_certificate_key /certs/server.key;
    ssl_client_certificate /certs/ca.pem; ssl_verify_client optional;
    location / {{
      add_header X-Client-Verify $ssl_client_verify always;
      proxy_set_header Host $http_host;
      proxy_set_header X-Client-Cert $ssl_client_escaped_cert;   # replaces anything the client sent
      proxy_pass http://host.docker.internal:{idp_port};
    }}
  }}
  server {{
    listen 8444 ssl;
    ssl_certificate /certs/server.pem; ssl_certificate_key /certs/server.key;
    ssl_client_certificate /certs/ca.pem; ssl_verify_client optional;
    location / {{
      proxy_set_header Host $http_host;
      proxy_set_header X-Client-Cert $ssl_client_escaped_cert;
      proxy_pass http://host.docker.internal:{orders_port};
    }}
  }}
}}
""")
    issuer = f"http://127.0.0.1:{idp_port}"
    env = {**os.environ, "IDP_ISSUER": issuer, "IDP_DATABASE_URL": f"sqlite+aiosqlite:///{tmp / 'm.db'}",
           "IDP_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(), "IDP_REDIS_URL": "",
           "IDP_MTLS_CERT_HEADER": "X-Client-Cert", "IDP_MTLS_PROXY_IPS": PRIVATE_NETS,
           "IDP_CLEANUP_INTERVAL": "0", "IDP_WEBHOOK_INTERVAL": "0", "IDP_LOG_LEVEL": "WARNING"}  # fmt: skip
    _seed(env["IDP_DATABASE_URL"], thumbprint(client))
    orders_env = {**os.environ, "ORDERS_ISSUER": issuer, "ORDERS_JWKS_URL": f"{issuer}/jwks.json",
                  "ORDERS_MTLS_CERT_HEADER": "X-Client-Cert"}  # fmt: skip
    procs = [
        subprocess.Popen([sys.executable, "-m", "uvicorn", "idp.main:create_app", "--factory", "--host", "0.0.0.0", "--port", str(idp_port), "--log-level", "warning"], env=env),  # noqa: S603,S104
        subprocess.Popen([sys.executable, "-m", "uvicorn", "orders_api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", str(orders_port), "--log-level", "warning"], env=orders_env),  # noqa: S603,S104
    ]  # fmt: skip
    container = (
        DockerContainer("nginx:1.27-alpine")
        .with_volume_mapping(str(tmp / "nginx.conf"), "/etc/nginx/nginx.conf", "ro")
        .with_volume_mapping(str(tmp), "/certs", "ro")
        .with_exposed_ports(8443, 8444)
        .with_kwargs(extra_hosts={"host.docker.internal": "host-gateway"})
    )
    try:
        wait_http(f"{issuer}/healthz")
        wait_http(f"http://127.0.0.1:{orders_port}/healthz")
        with container:
            wait_for_logs(container, "start worker process", timeout=30)
            host = container.get_container_host_ip()
            yield {
                "idp": f"https://localhost:{container.get_exposed_port(8443)}",
                "orders": f"https://localhost:{container.get_exposed_port(8444)}",
                "ca": str(tmp / "ca.pem"), "host": host,
                "client": (pem(client), key_pem(client_key)), "rogue": (pem(rogue), key_pem(rogue_key)),
                "thumb": thumbprint(client), "tmp": tmp,
            }  # fmt: skip
    finally:
        for proc in procs:
            proc.terminate()
            proc.wait(timeout=10)


def _server_pair(
    ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    return make_key_and_cert("localhost", (ca_key, ca.subject), san="localhost")


def _seed(url: str, pin: str) -> None:
    import asyncio  # noqa: PLC0415

    from idp.bootstrap import add_client, add_resource  # noqa: PLC0415
    from idp.domain.entities import AUTH_TLS, GRANT_CLIENT_CREDENTIALS  # noqa: PLC0415
    from idp.infra.db.session import create_all, create_engine, create_sessionmaker  # noqa: PLC0415

    async def go() -> None:
        engine = create_engine(url)
        await create_all(engine)
        async with create_sessionmaker(engine)() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "svc-client", ["orders:read"], auth_method=AUTH_TLS,
                             grant_types=(GRANT_CLIENT_CREDENTIALS,), mtls_thumbprints=(pin,))  # fmt: skip
        await engine.dispose()

    asyncio.run(go())


def client_with(world: dict[str, object], which: str | None) -> httpx.Client:
    """A client that trusts the test CA and (optionally) presents a client certificate.
    An explicit SSLContext: httpx 0.28 ignores `cert=` when `verify` is a path string."""
    context = ssl.create_default_context(cafile=str(world["ca"]))
    if which:
        tmp: Path = world["tmp"]  # type: ignore[assignment]
        cert_pem, key = cast("tuple[bytes, bytes]", world[which])
        (tmp / f"{which}.crt").write_bytes(cert_pem)
        (tmp / f"{which}.key").write_bytes(key)
        context.load_cert_chain(str(tmp / f"{which}.crt"), str(tmp / f"{which}.key"))
    return httpx.Client(verify=context, timeout=15)


FORM = {"grant_type": "client_credentials", "client_id": "svc-client", "resource": "orders-api"}


def test_the_idp_authenticates_the_client_by_its_certificate_and_binds_the_token(
    mtls_world: dict[str, object],
) -> None:
    idp = str(mtls_world["idp"])

    with client_with(mtls_world, "client") as c:
        issued = c.post(f"{idp}/token", data=FORM)
    with client_with(mtls_world, None) as c:
        no_cert = c.post(f"{idp}/token", data=FORM)
    with client_with(mtls_world, "rogue") as c:
        wrong_cert = c.post(f"{idp}/token", data=FORM)

    assert issued.status_code == 200, issued.text
    assert (
        no_cert.status_code == 401 and wrong_cert.status_code == 401
    )  # a valid CA cert is not enough: it must be pinned
    payload = base64.urlsafe_b64decode(issued.json()["access_token"].split(".")[1] + "==")
    assert mtls_world["thumb"].encode() in payload  # type: ignore[attr-defined]  # cnf x5t#S256


def test_the_proxy_overwrites_a_forged_certificate_header(mtls_world: dict[str, object]) -> None:
    idp = str(mtls_world["idp"])
    with client_with(mtls_world, "client") as good:
        genuine = good.post(f"{idp}/token", data=FORM)
    forged_header = genuine.request.headers  # noqa: F841
    with client_with(mtls_world, None) as c:
        # no certificate on the connection, but the attacker sends the right client's header
        from urllib.parse import quote  # noqa: PLC0415

        pem_text = quote(mtls_world["client"][0].decode())  # type: ignore[index]
        forged = c.post(f"{idp}/token", data=FORM, headers={"X-Client-Cert": pem_text})

    assert (
        genuine.status_code == 200 and forged.status_code == 401
    )  # nginx replaced the header with ""


def test_the_resource_server_accepts_a_bound_token_only_with_the_same_certificate(
    mtls_world: dict[str, object],
) -> None:
    idp, orders = str(mtls_world["idp"]), str(mtls_world["orders"])
    with client_with(mtls_world, "client") as c:
        token = c.post(f"{idp}/token", data=FORM).json()["access_token"]
        owner = c.get(f"{orders}/orders", headers={"Authorization": f"Bearer {token}"})
    with client_with(mtls_world, "rogue") as c:
        thief = c.get(f"{orders}/orders", headers={"Authorization": f"Bearer {token}"})
    with client_with(mtls_world, None) as c:
        bare = c.get(f"{orders}/orders", headers={"Authorization": f"Bearer {token}"})

    assert owner.status_code == 200
    assert (
        thief.status_code == 401 and bare.status_code == 401
    )  # a stolen token without the key is useless
