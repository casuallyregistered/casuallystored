"""Real WebAuthn / FIDO2 Passkey engine (ECDSA P-256 / COSE alg -7 + RFC 8949 CBOR).

All passkey private keys are generated and signed inside Python and stored
encrypted in CasuallyStored's AES-256-GCM SQLite vault. Untrusted web pages
only ever receive public attestation/assertion payloads.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


# AAGUID identifying CasuallyStored software authenticator (16 deterministic bytes)
CASUALLYSTORED_AAGUID = bytes.fromhex("c5a110570e1d4a8bb941ca50a11e5701")


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


# --- Minimal RFC 8949 Canonical CBOR Encoder (for COSE_Key & attestationObject) ---
def _cbor_head(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 0x100:
        return bytes([prefix | 24, n])
    if n < 0x10000:
        return bytes([prefix | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([prefix | 26]) + struct.pack(">I", n)
    return bytes([prefix | 27]) + struct.pack(">Q", n)


def cbor_encode(obj: Any) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        # Canonical CBOR orders keys by encoded byte length, then lexicographically
        encoded_pairs = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        encoded_pairs.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return _cbor_head(5, len(encoded_pairs)) + b"".join(k + v for k, v in encoded_pairs)
    raise TypeError(f"Unsupported CBOR type: {type(obj)!r}")


def _ec_public_xy(pub: ec.EllipticCurvePublicKey) -> tuple[bytes, bytes]:
    nums = pub.public_numbers()
    return nums.x.to_bytes(32, "big"), nums.y.to_bytes(32, "big")


def _encode_cose_es256(pub: ec.EllipticCurvePublicKey) -> bytes:
    x, y = _ec_public_xy(pub)
    cose_key = {
        1: 2,    # kty: EC2
        3: -7,   # alg: ES256
        -1: 1,   # crv: P-256
        -2: x,   # x coordinate (32 bytes)
        -3: y,   # y coordinate (32 bytes)
    }
    return cbor_encode(cose_key)


def create_passkey_credential(
    *,
    rp_id: str,
    rp_name: str,
    origin: str,
    challenge_b64u: str,
    user_id_b64u: str,
    user_name: str,
    user_display_name: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Generate an ECDSA P-256 passkey and return (vault_fields, webauthn_response)."""
    rp_id_clean = rp_id.strip().lower()
    if not rp_id_clean:
        raise ValueError("rp_id is required.")

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    cred_id = os.urandom(32)
    cred_id_b64u = b64u_encode(cred_id)

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    cose_pub = _encode_cose_es256(pub)
    rp_id_hash = hashlib.sha256(rp_id_clean.encode("utf-8")).digest()
    # Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
    flags = 0x01 | 0x04 | 0x08 | 0x10 | 0x40
    sign_count = 0
    attested_cred_data = CASUALLYSTORED_AAGUID + struct.pack(">H", len(cred_id)) + cred_id + cose_pub
    auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", sign_count) + attested_cred_data

    attestation_obj = cbor_encode({
        "fmt": "none",
        "attStmt": {},
        "authData": auth_data,
    })

    client_data_json = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": challenge_b64u,
            "origin": origin,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    vault_fields = {
        "title": f"{rp_name or rp_id_clean} Passkey",
        "category": "passkey",
        "username": user_name,
        "url": origin,
        "tags": ["passkey", rp_id_clean],
        "notes": f"WebAuthn ES256 passkey for {rp_id_clean} ({user_display_name or user_name}).",
        "passkey_rp_id": rp_id_clean,
        "passkey_rp_name": rp_name or rp_id_clean,
        "passkey_credential_id": cred_id_b64u,
        "passkey_user_id": user_id_b64u,
        "passkey_user_name": user_name,
        "passkey_user_display_name": user_display_name or user_name,
        "passkey_private_key_pem": priv_pem,
        "passkey_public_key_spki": b64u_encode(pub_spki),
        "passkey_sign_count": sign_count,
    }

    webauthn_response = {
        "id": cred_id_b64u,
        "rawId": cred_id_b64u,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64u_encode(client_data_json),
            "attestationObject": b64u_encode(attestation_obj),
            "authenticatorData": b64u_encode(auth_data),
            "publicKey": b64u_encode(pub_spki),
            "publicKeyAlgorithm": -7,
            "transports": ["internal", "hybrid"],
        },
    }
    return vault_fields, webauthn_response


def sign_passkey_assertion(
    *,
    item: dict[str, Any],
    origin: str,
    challenge_b64u: str,
) -> tuple[int, dict[str, Any]]:
    """Sign a WebAuthn get() challenge with the stored ECDSA P-256 private key."""
    rp_id = str(item.get("passkey_rp_id", "")).strip().lower()
    priv_pem = str(item.get("passkey_private_key_pem", ""))
    cred_id_b64u = str(item.get("passkey_credential_id", ""))
    user_id_b64u = str(item.get("passkey_user_id", ""))
    if not rp_id or not priv_pem or not cred_id_b64u:
        raise ValueError("Vault item is not a valid WebAuthn passkey.")

    priv = serialization.load_pem_private_key(priv_pem.encode("ascii"), password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise ValueError("Stored passkey is not an ECDSA key.")

    new_count = int(item.get("passkey_sign_count", 0)) + 1
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    # Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
    flags = 0x01 | 0x04 | 0x08 | 0x10
    auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", new_count)

    client_data_json = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": challenge_b64u,
            "origin": origin,
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    client_data_hash = hashlib.sha256(client_data_json).digest()

    signature_der = priv.sign(auth_data + client_data_hash, ec.ECDSA(hashes.SHA256()))

    assertion = {
        "id": cred_id_b64u,
        "rawId": cred_id_b64u,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64u_encode(client_data_json),
            "authenticatorData": b64u_encode(auth_data),
            "signature": b64u_encode(signature_der),
            "userHandle": user_id_b64u,
        },
    }
    return new_count, assertion
