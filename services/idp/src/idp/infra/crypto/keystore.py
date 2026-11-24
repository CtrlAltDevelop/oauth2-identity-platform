"""Signing-key generation and at-rest encryption (AES-256-GCM, kid bound as AAD)."""

import base64
import binascii
import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from joserfc.jwk import ECKey, Key, KeyParameters, RSAKey

MASTER_KEY_BYTES = 32
NONCE_BYTES = 12
RSA_KEY_BITS = 2048
KID_RANDOM_BYTES = 4
SUPPORTED_ALGS = ("ES256", "RS256")


class KeyDecryptionError(Exception):
    """The stored private key could not be decrypted (wrong master key or tampering)."""


@dataclass(frozen=True)
class SigningKey:
    kid: str
    alg: str
    public_jwk: dict[str, Any]
    private_key_enc: bytes


def parse_master_key(encoded: str) -> bytes:
    try:
        key = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("master key must be valid base64") from exc
    if len(key) != MASTER_KEY_BYTES:
        raise ValueError(f"master key must be {MASTER_KEY_BYTES} bytes")
    return key


def generate_signing_key(master_key: bytes, alg: str = "ES256") -> SigningKey:
    if alg not in SUPPORTED_ALGS:
        raise ValueError(f"unsupported alg: {alg}")
    kid = f"{datetime.now(UTC):%Y-%m}-{secrets.token_hex(KID_RANDOM_BYTES)}"
    params: KeyParameters = {"kid": kid, "use": "sig", "alg": alg}
    key: Key = (
        ECKey.generate_key("P-256", parameters=params)
        if alg == "ES256"
        else RSAKey.generate_key(RSA_KEY_BITS, parameters=params)
    )
    private_json = json.dumps(key.as_dict(private=True)).encode()
    return SigningKey(
        kid=kid,
        alg=alg,
        public_jwk=key.as_dict(private=False),
        private_key_enc=_encrypt(master_key, private_json, aad=kid.encode()),
    )


def load_private_key(signing_key: SigningKey, master_key: bytes) -> Key:
    plaintext = _decrypt(master_key, signing_key.private_key_enc, aad=signing_key.kid.encode())
    jwk = json.loads(plaintext)
    return ECKey.import_key(jwk) if jwk["kty"] == "EC" else RSAKey.import_key(jwk)


def _encrypt(master_key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(master_key).encrypt(nonce, plaintext, aad)


def _decrypt(master_key: bytes, blob: bytes, aad: bytes) -> bytes:
    nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    try:
        return AESGCM(master_key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:  # ValueError: truncated/corrupt blob
        raise KeyDecryptionError("cannot decrypt signing key") from exc


def seal(master_key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt a secret at rest (TOTP seeds). `aad` binds the blob to its owner row."""
    return _encrypt(master_key, plaintext, aad)


def unseal(master_key: bytes, blob: bytes, aad: bytes) -> bytes:
    return _decrypt(master_key, blob, aad)
