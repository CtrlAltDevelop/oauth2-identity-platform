import base64
import os
from dataclasses import replace

import pytest
from idp.infra.crypto.keystore import (
    KeyDecryptionError,
    generate_signing_key,
    load_private_key,
    parse_master_key,
)
from joserfc import jwt
from joserfc.jwk import KeySet

MASTER = os.urandom(32)


def test_public_jwk_never_contains_private_parameters() -> None:
    key = generate_signing_key(MASTER)

    assert key.alg == "ES256"
    assert key.public_jwk["kid"] == key.kid
    assert key.public_jwk["use"] == "sig"
    assert "d" not in key.public_jwk


def test_private_key_round_trips_and_signs_verifiable_tokens() -> None:
    key = generate_signing_key(MASTER)
    private = load_private_key(key, MASTER)

    token = jwt.encode(
        {"alg": "ES256", "kid": key.kid}, {"sub": "x"}, private, algorithms=["ES256"]
    )

    decoded = jwt.decode(
        token, KeySet.import_key_set({"keys": [key.public_jwk]}), algorithms=["ES256"]
    )
    assert decoded.claims == {"sub": "x"}


def test_rsa_keys_are_supported() -> None:
    key = generate_signing_key(MASTER, alg="RS256")

    assert key.public_jwk["kty"] == "RSA"
    assert load_private_key(key, MASTER) is not None


def test_decrypt_fails_with_wrong_master_key() -> None:
    key = generate_signing_key(MASTER)

    with pytest.raises(KeyDecryptionError):
        load_private_key(key, os.urandom(32))


def test_ciphertext_is_bound_to_its_kid() -> None:
    key = generate_signing_key(MASTER)

    with pytest.raises(KeyDecryptionError):
        load_private_key(replace(key, kid="another-kid"), MASTER)


def test_generated_keys_have_unique_kids() -> None:
    assert generate_signing_key(MASTER).kid != generate_signing_key(MASTER).kid


def test_parse_master_key_requires_32_bytes() -> None:
    assert parse_master_key(base64.b64encode(MASTER).decode()) == MASTER
    with pytest.raises(ValueError, match="32 bytes"):
        parse_master_key(base64.b64encode(b"short").decode())


def test_truncated_ciphertext_is_a_decryption_error_not_a_crash() -> None:
    key = generate_signing_key(MASTER)

    with pytest.raises(KeyDecryptionError):
        load_private_key(replace(key, private_key_enc=b"short"), MASTER)
