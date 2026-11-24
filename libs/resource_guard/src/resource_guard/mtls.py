"""Client certificate thumbprints for RFC 8705 bound tokens (cert forwarded by a trusted proxy)."""

import base64
import hashlib
from datetime import UTC, datetime
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

MAX_CERT_HEADER = 8192


def thumbprint_from_header(value: str | None) -> str | None:
    """SHA-256 thumbprint (base64url) of the forwarded certificate, or None if absent/invalid.

    The proxy has already verified the TLS handshake; here the certificate is only parsed and
    checked for validity dates. The header MUST be set by the proxy and stripped from client
    requests, which is why the caller also checks the proxy's address.
    """
    if not value or len(value) > MAX_CERT_HEADER:
        return None
    try:
        cert = x509.load_pem_x509_certificate(unquote(value).encode())
    except ValueError:
        return None
    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        return None
    digest = hashlib.sha256(cert.public_bytes(Encoding.DER)).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
