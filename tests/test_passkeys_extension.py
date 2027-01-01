"""Automated tests for WebAuthn ECDSA P-256 passkeys, CBOR attestation, domain matching & extension CORS."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from casuallystored.config import AppConfig
from casuallystored.crypto import KdfParams
from casuallystored.guard_wall import GuardWallManager
from casuallystored.passkeys import b64u_decode, b64u_encode, create_passkey_credential, sign_passkey_assertion
from casuallystored.server import create_app
from casuallystored.vault import VaultRepository

FAST_KDF = KdfParams(n=2**12, r=8, p=1)


def test_passkey_es256_create_and_signature_verifies_cryptographically() -> None:
    challenge = b64u_encode(b"random-server-challenge-12345678")
    user_id = b64u_encode(b"user-42")

    vault_fields, cred = create_passkey_credential(
        rp_id="github.com",
        rp_name="GitHub",
        origin="https://github.com",
        challenge_b64u=challenge,
        user_id_b64u=user_id,
        user_name="casuallyregistered",
        user_display_name="Casual User",
    )
    assert cred["type"] == "public-key"
    assert cred["response"]["publicKeyAlgorithm"] == -7
    assert vault_fields["passkey_rp_id"] == "github.com"

    # Now sign a WebAuthn get() challenge and cryptographically verify the ECDSA signature!
    get_challenge = b64u_encode(b"login-challenge-987654321")
    new_count, assertion = sign_passkey_assertion(
        item=vault_fields,
        origin="https://github.com",
        challenge_b64u=get_challenge,
    )
    assert new_count == 1
    assert assertion["id"] == cred["id"]

    # Verify ECDSA P-256 signature using the exported SPKI public key
    pub_der = b64u_decode(cred["response"]["publicKey"])
    pub_key = serialization.load_der_public_key(pub_der)
    assert isinstance(pub_key, ec.EllipticCurvePublicKey)

    auth_data = b64u_decode(assertion["response"]["authenticatorData"])
    client_data = b64u_decode(assertion["response"]["clientDataJSON"])
    sig_der = b64u_decode(assertion["response"]["signature"])
    signed_bytes = auth_data + hashlib.sha256(client_data).digest()
    # Raises InvalidSignature if verification fails
    pub_key.verify(sig_der, signed_bytes, ec.ECDSA(hashes.SHA256()))


def test_extension_cors_and_passkey_api_endpoints(tmp_path: Path) -> None:
    async def scenario() -> None:
        cfg = AppConfig(
            root_dir=tmp_path,
            data_dir=tmp_path / "data",
            backups_dir=tmp_path / "backups",
            db_path=tmp_path / "data" / "ext.db",
        )
        repo = VaultRepository(cfg.db_path)
        wall = GuardWallManager(repo, kdf_params=FAST_KDF)
        app = create_app(cfg, repo=repo, guard_wall=wall)

        async with TestClient(TestServer(app)) as client:
            ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
            evil_origin = "https://evil.example.com"

            # Extension Origin gets CORS header; untrusted web origin does NOT
            r_ext = await client.get("/api/bootstrap", headers={"Origin": ext_origin})
            assert r_ext.headers.get("Access-Control-Allow-Origin") == ext_origin
            boot = await r_ext.json()
            csrf = boot["csrf_token"]

            r_evil = await client.get("/api/bootstrap", headers={"Origin": evil_origin})
            assert "Access-Control-Allow-Origin" not in r_evil.headers

            headers = {"Origin": ext_origin, "X-CasuallyStored-CSRF": csrf}
            await client.post("/api/vault/init", headers=headers, json={"passphrase": "ExtVaultMaster!2027"})

            # Create passkey via API
            r_pk = await client.post(
                "/api/passkeys/create",
                headers=headers,
                json={
                    "rp_id": "example.com",
                    "rp_name": "Example",
                    "origin": "https://example.com",
                    "challenge": b64u_encode(b"create-chal"),
                    "user_id": b64u_encode(b"uid-1"),
                    "user_name": "casual@example.com",
                },
            )
            assert r_pk.status == 201
            pk_data = await r_pk.json()
            # Private key PEM must NEVER be leaked in API responses!
            assert "passkey_private_key_pem" not in pk_data["item"]

            # Match by domain finds the passkey
            r_match = await client.get("/api/extension/match?url=https://app.example.com/login", headers={"Origin": ext_origin})
            assert r_match.status == 200
            matched = (await r_match.json())["items"]
            assert len(matched) == 1
            assert matched[0]["category"] == "passkey"

            # Sign assertion via /api/passkeys/get increments sign count
            r_get = await client.post(
                "/api/passkeys/get",
                headers=headers,
                json={
                    "rp_id": "example.com",
                    "origin": "https://example.com",
                    "challenge": b64u_encode(b"get-chal"),
                },
            )
            assert r_get.status == 200
            assert (await r_get.json())["assertion"]["id"] == pk_data["credential"]["id"]

    asyncio.run(scenario())
