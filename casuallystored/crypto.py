"""Envelope cryptography for CasuallyStored (scrypt KDF + AES-256-GCM)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEK_BYTES = 32
SALT_BYTES = 32
NONCE_BYTES = 12
DEK_AAD = b"casuallystored:dek:v1"
BACKUP_AAD = b"casuallystored:backup:v1"


class VaultCryptoError(Exception):
    """Raised when decryption or authentication fails."""


@dataclass(frozen=True)
class KdfParams:
    n: int = 2**15
    r: int = 8
    p: int = 1
    dklen: int = 32

    def to_dict(self) -> dict[str, int]:
        return {"n": self.n, "r": self.r, "p": self.p, "dklen": self.dklen}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KdfParams":
        return cls(
            n=int(data["n"]),
            r=int(data["r"]),
            p=int(data["p"]),
            dklen=int(data.get("dklen", 32)),
        )


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode("ascii"))


def derive_kek(passphrase: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a 256-bit Key Encryption Key using memory-hard scrypt."""
    if not passphrase:
        raise VaultCryptoError("Master passphrase cannot be empty.")
    # maxmem gives OpenSSL enough headroom for N=2**15..2**17
    maxmem = max(64 * 1024 * 1024, 256 * params.n * params.r)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=params.n,
        r=params.r,
        p=params.p,
        maxmem=maxmem,
        dklen=params.dklen,
    )


def generate_dek() -> bytearray:
    """Generate a fresh 256-bit Data Encryption Key stored in a zeroable bytearray."""
    return bytearray(os.urandom(DEK_BYTES))


def zero_bytes(buf: bytearray | None) -> None:
    """Best-effort overwrite of a mutable secret key buffer in memory."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def wrap_dek(dek: bytes | bytearray, passphrase: str, params: KdfParams | None = None) -> dict[str, Any]:
    """Encrypt the vault DEK under a freshly salted scrypt-derived KEK."""
    kdf = params or KdfParams()
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    kek = derive_kek(passphrase, salt, kdf)
    ciphertext = AESGCM(kek).encrypt(nonce, bytes(dek), DEK_AAD)
    return {
        "kdf": "scrypt",
        "kdf_params": kdf.to_dict(),
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "wrapped_dek": b64e(ciphertext),
    }


def unwrap_dek(envelope: dict[str, Any], passphrase: str) -> bytearray:
    """Authenticate the master passphrase and return the decrypted vault DEK."""
    try:
        kdf = KdfParams.from_dict(envelope["kdf_params"])
        salt = b64d(envelope["salt"])
        nonce = b64d(envelope["nonce"])
        ciphertext = b64d(envelope["wrapped_dek"])
        kek = derive_kek(passphrase, salt, kdf)
        plain = AESGCM(kek).decrypt(nonce, ciphertext, DEK_AAD)
        return bytearray(plain)
    except (InvalidTag, KeyError, ValueError, TypeError) as exc:
        raise VaultCryptoError("Invalid master passphrase or corrupted vault header.") from exc


def encrypt_json(dek: bytes | bytearray, payload: dict[str, Any], aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt a JSON-serializable dict with AES-256-GCM and a fresh 96-bit nonce."""
    nonce = os.urandom(NONCE_BYTES)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct = AESGCM(bytes(dek)).encrypt(nonce, raw, aad)
    return nonce, ct


def decrypt_json(dek: bytes | bytearray, nonce: bytes, ciphertext: bytes, aad: bytes) -> dict[str, Any]:
    """Decrypt and authenticate an AES-256-GCM JSON payload."""
    try:
        raw = AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise VaultCryptoError("Decrypted payload is not a JSON object.")
        return data
    except (InvalidTag, ValueError, TypeError) as exc:
        raise VaultCryptoError("Vault entry failed authentication check.") from exc


def encrypt_backup_bundle(payload: dict[str, Any], passphrase: str, params: KdfParams | None = None) -> dict[str, Any]:
    """Create a standalone encrypted .cstore backup file authenticated with AES-256-GCM."""
    kdf = params or KdfParams()
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    kek = derive_kek(passphrase, salt, kdf)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct = AESGCM(kek).encrypt(nonce, raw, BACKUP_AAD)
    return {
        "format": "casuallystored-backup",
        "version": 1,
        "kdf": "scrypt",
        "kdf_params": kdf.to_dict(),
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ct),
    }


def decrypt_backup_bundle(bundle: dict[str, Any], passphrase: str) -> dict[str, Any]:
    """Decrypt and verify a standalone .cstore backup file."""
    if bundle.get("format") != "casuallystored-backup" or int(bundle.get("version", 0)) != 1:
        raise VaultCryptoError("Unsupported backup file format.")
    try:
        kdf = KdfParams.from_dict(bundle["kdf_params"])
        salt = b64d(bundle["salt"])
        nonce = b64d(bundle["nonce"])
        ct = b64d(bundle["ciphertext"])
        kek = derive_kek(passphrase, salt, kdf)
        raw = AESGCM(kek).decrypt(nonce, ct, BACKUP_AAD)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise VaultCryptoError("Backup payload is malformed.")
        return data
    except (InvalidTag, KeyError, ValueError, TypeError) as exc:
        raise VaultCryptoError("Wrong backup passphrase or tampered backup file.") from exc
