"""Automated tests for SQLite vault encryption-at-rest, Guard Wall, audit, CSV & backups."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from casuallystored.audit import run_security_audit
from casuallystored.crypto import KdfParams, VaultCryptoError
from casuallystored.guard_wall import GuardWallLockedError, GuardWallManager, GuardWallRateLimitError
from casuallystored.vault import VaultRepository

FAST_KDF = KdfParams(n=2**12, r=8, p=1)


def test_vault_encrypts_everything_at_rest(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    repo = VaultRepository(db_path)
    dek = repo.initialize("MyMasterPassphrase!2027", FAST_KDF)

    created = repo.create_item(
        dek,
        {
            "title": "SecretWorkshopServer",
            "category": "login",
            "username": "casuallyregistered@example.com",
            "password": "UltraUniqueSecretPassword#987",
            "url": "https://workshop.example.com",
            "notes": "PrivateSSHKeyFingerprintXYZ",
        },
    )
    assert created["title"] == "SecretWorkshopServer"

    # Raw SQLite file bytes must contain ZERO plaintext secrets or titles!
    raw_db = db_path.read_bytes()
    assert b"SecretWorkshopServer" not in raw_db
    assert b"UltraUniqueSecretPassword" not in raw_db
    assert b"PrivateSSHKeyFingerprintXYZ" not in raw_db
    assert b"MyMasterPassphrase" not in raw_db

    # Decryption round-trip works
    fetched = repo.get_item(dek, created["id"])
    assert fetched is not None
    assert fetched["password"] == "UltraUniqueSecretPassword#987"


def test_guard_wall_autolock_backoff_and_rotation(tmp_path: Path) -> None:
    repo = VaultRepository(tmp_path / "gw.db")
    wall = GuardWallManager(repo, kdf_params=FAST_KDF, max_failed_before_delay=3)
    wall.initialize("InitialPassphrase#1")
    wall.lock()

    with pytest.raises(GuardWallLockedError):
        wall.require_dek()

    # 3 failed attempts trigger exponential backoff cooldown
    t0 = 1000.0
    for i in range(3):
        with pytest.raises(VaultCryptoError):
            wall.unlock("wrong-passphrase", now=t0 + i)

    with pytest.raises(GuardWallRateLimitError):
        wall.unlock("InitialPassphrase#1", now=t0 + 2.5)

    # After cooldown expires, valid passphrase unlocks cleanly
    st = wall.unlock("InitialPassphrase#1", now=t0 + 20.0)
    assert st["unlocked"] is True

    # Rotate master passphrase
    wall.rotate_passphrase("InitialPassphrase#1", "RotatedPassphrase#2", now=t0 + 25.0)
    wall.lock()
    with pytest.raises(VaultCryptoError):
        wall.unlock("InitialPassphrase#1", now=t0 + 30.0)
    assert wall.unlock("RotatedPassphrase#2", now=t0 + 31.0)["unlocked"] is True

    # Passive reads (touch=False, e.g. F5 refresh / TOTP refresh) must NOT reset auto-lock timer
    before_rem = wall.status(now=t0 + 131.0)["auto_lock_remaining_sec"]
    assert before_rem == 500
    wall.require_dek(now=t0 + 131.0, touch=False)
    after_passive_rem = wall.status(now=t0 + 131.0)["auto_lock_remaining_sec"]
    assert after_passive_rem == 500

    # Explicit touch resets countdown back to full 600s
    assert wall.touch(now=t0 + 131.0)["auto_lock_remaining_sec"] == 600

    # Auto-lock triggers after inactivity (default 10 min = 600s)
    assert wall.check_auto_lock(now=t0 + 131.0 + 601.0) is True
    assert wall.status(now=t0 + 131.0 + 602.0)["unlocked"] is False


def test_security_audit_detects_weak_reused_stale_http_and_no2fa(tmp_path: Path) -> None:
    repo = VaultRepository(tmp_path / "audit.db")
    dek = repo.initialize("AuditMasterPass#2027", FAST_KDF)
    old_date = (datetime.now(timezone.utc) - timedelta(days=220)).isoformat(timespec="seconds").replace("+00:00", "Z")

    repo.create_item(dek, {"title": "WeakSite", "category": "login", "password": "password", "url": "http://insecure.example.com", "password_updated_at": old_date})
    repo.create_item(dek, {"title": "ReusedA", "category": "login", "password": "SameStrongPassword!2027#A", "url": "https://a.example.com"})
    repo.create_item(dek, {"title": "ReusedB", "category": "login", "password": "SameStrongPassword!2027#A", "url": "https://b.example.com", "totp_secret": "JBSWY3DPEHPK3PXP"})

    report = run_security_audit(repo.list_items(dek))
    assert report["counts"]["weak"] == 1
    assert report["counts"]["reused"] == 2
    assert report["counts"]["stale"] == 1
    assert report["counts"]["http"] == 1
    assert report["counts"]["missing_2fa"] == 2
    assert report["score"] < 80


def test_csv_import_and_encrypted_backup_restore(tmp_path: Path) -> None:
    repo = VaultRepository(tmp_path / "io.db")
    dek = repo.initialize("ImportMasterPass#2027", FAST_KDF)

    csv_data = (
        "name,url,username,password,note\n"
        "GitHub,https://github.com,casuallyregistered,StrongGitPass!88,Main repo\n"
        "Discord,https://discord.com,casualuser,StrongDiscPass!99,Workshop\n"
    )
    res = repo.import_csv(dek, csv_data)
    assert res == {"imported": 2, "skipped": 0}

    backups_dir = tmp_path / "backups"
    info = repo.save_backup_file(dek, "BackupPass!2027", backups_dir, FAST_KDF)
    assert (backups_dir / info["filename"]).exists()

    # Restore into a fresh vault
    repo2 = VaultRepository(tmp_path / "restored.db")
    dek2 = repo2.initialize("SecondVaultPass#2027", FAST_KDF)
    import json
    bundle = json.loads((backups_dir / info["filename"]).read_text(encoding="utf-8"))
    restored = repo2.import_encrypted_backup(dek2, bundle, "BackupPass!2027")
    assert restored["imported"] == 2
    assert {i["title"] for i in repo2.list_items(dek2)} == {"GitHub", "Discord"}
