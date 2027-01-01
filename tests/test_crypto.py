"""Automated cryptography & envelope-encryption tests for CasuallyStored."""

from __future__ import annotations

import pytest

from casuallystored.crypto import (
    KdfParams,
    VaultCryptoError,
    decrypt_backup_bundle,
    decrypt_json,
    encrypt_backup_bundle,
    encrypt_json,
    generate_dek,
    unwrap_dek,
    wrap_dek,
    zero_bytes,
)

FAST_KDF = KdfParams(n=2**12, r=8, p=1)


def test_dek_wrap_unwrap_and_wrong_passphrase() -> None:
    dek = generate_dek()
    envelope = wrap_dek(dek, "correct-horse-battery-staple", FAST_KDF)
    recovered = unwrap_dek(envelope, "correct-horse-battery-staple")
    assert bytes(recovered) == bytes(dek)

    with pytest.raises(VaultCryptoError):
        unwrap_dek(envelope, "wrong-passphrase-123")


def test_item_aes_gcm_tamper_and_aad_binding() -> None:
    dek = generate_dek()
    aad_a = b"casuallystored:item:id-a:v1"
    aad_b = b"casuallystored:item:id-b:v1"
    payload = {"title": "GitHub", "password": "SuperSecretValue!99"}

    nonce, ct = encrypt_json(dek, payload, aad_a)
    assert b"SuperSecretValue" not in ct
    assert decrypt_json(dek, nonce, ct, aad_a) == payload

    # Cross-item AAD swap must fail authentication
    with pytest.raises(VaultCryptoError):
        decrypt_json(dek, nonce, ct, aad_b)

    # Bit-flip tamper on ciphertext must fail authentication
    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(VaultCryptoError):
        decrypt_json(dek, nonce, bytes(tampered), aad_a)


def test_zero_bytes_scrubs_key_buffer() -> None:
    dek = generate_dek()
    assert any(b != 0 for b in dek)
    zero_bytes(dek)
    assert all(b == 0 for b in dek)


def test_encrypted_backup_roundtrip_and_tamper() -> None:
    bundle = encrypt_backup_bundle({"items": [{"title": "SSH"}]}, "backup-secret-pass", FAST_KDF)
    assert bundle["format"] == "casuallystored-backup"
    recovered = decrypt_backup_bundle(bundle, "backup-secret-pass")
    assert recovered["items"][0]["title"] == "SSH"

    with pytest.raises(VaultCryptoError):
        decrypt_backup_bundle(bundle, "bad-backup-pass")
