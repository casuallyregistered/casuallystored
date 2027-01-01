"""Thread-safe SQLite WAL repository with AES-256-GCM encrypted vault items."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
)


VALID_CATEGORIES = ("login", "card", "note", "api_key", "passkey")


DEFAULT_GENERATOR_PRESET: dict[str, Any] = {
    "mode": "password",
    "length": 20,
    "use_lower": True,
    "use_upper": True,
    "use_digits": True,
    "use_symbols": True,
    "min_lower": 4,
    "min_upper": 4,
    "min_digits": 3,
    "min_symbols": 2,
    "exclude_ambiguous": True,
    "word_count": 5,
    "separator": "-",
    "capitalize": True,
    "include_number": True,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _item_aad(item_id: str) -> bytes:
    return f"casuallystored:item:{item_id}:v1".encode("utf-8")


class VaultRepository:
    """Stores encrypted vault records and Guard Wall metadata in SQLite WAL."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vault_items (
                    id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    favorite INTEGER NOT NULL DEFAULT 0,
                    archived INTEGER NOT NULL DEFAULT 0,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM vault_meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def _set_meta(self, key: str, value: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def is_initialized(self) -> bool:
        return self._get_meta("kdf_envelope") is not None

    def initialize(self, passphrase: str, kdf_params: KdfParams | None = None) -> bytearray:
        if len(passphrase) < 8:
            raise ValueError("Master passphrase must be at least 8 characters.")
        with self._lock:
            if self.is_initialized():
                raise ValueError("Vault is already initialized.")
            dek = generate_dek()
            envelope = wrap_dek(dek, passphrase, kdf_params)
            now = utc_now()
            self._set_meta("kdf_envelope", json.dumps(envelope))
            self._set_meta("vault_created_at", now)
            self._set_meta("auto_lock_minutes", "10")
            self._set_meta("clipboard_clear_seconds", "30")
            self._set_meta("guard_wall_strict", "true")
            self._set_meta("ui_density", "comfortable")
            self.log_event("vault_initialized", "Encrypted vault initialized with scrypt + AES-256-GCM.")
            return dek

    def verify_and_unwrap(self, passphrase: str) -> bytearray:
        raw = self._get_meta("kdf_envelope")
        if not raw:
            raise VaultCryptoError("Vault has not been initialized yet.")
        envelope = json.loads(raw)
        return unwrap_dek(envelope, passphrase)

    def change_master_passphrase(
        self,
        dek: bytes | bytearray,
        new_passphrase: str,
        kdf_params: KdfParams | None = None,
    ) -> None:
        if len(new_passphrase) < 8:
            raise ValueError("New master passphrase must be at least 8 characters.")
        with self._lock:
            envelope = wrap_dek(dek, new_passphrase, kdf_params)
            self._set_meta("kdf_envelope", json.dumps(envelope))
            self.log_event("passphrase_rotated", "Master passphrase rotated and vault key re-wrapped.")

    def get_settings(self) -> dict[str, Any]:
        preset_raw = self._get_meta("generator_preset")
        preset = dict(DEFAULT_GENERATOR_PRESET)
        if preset_raw:
            try:
                loaded = json.loads(preset_raw)
                if isinstance(loaded, dict):
                    preset.update(loaded)
            except ValueError:
                pass
        return {
            "auto_lock_minutes": int(self._get_meta("auto_lock_minutes", "10") or "10"),
            "clipboard_clear_seconds": int(self._get_meta("clipboard_clear_seconds", "30") or "30"),
            "guard_wall_strict": (self._get_meta("guard_wall_strict", "true") or "true").lower() == "true",
            "ui_density": self._get_meta("ui_density", "comfortable") or "comfortable",
            "vault_created_at": self._get_meta("vault_created_at", ""),
            "generator_preset": preset,
        }

    def update_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "auto_lock_minutes" in patch:
                val = max(1, min(120, int(patch["auto_lock_minutes"])))
                self._set_meta("auto_lock_minutes", str(val))
            if "clipboard_clear_seconds" in patch:
                val = max(5, min(180, int(patch["clipboard_clear_seconds"])))
                self._set_meta("clipboard_clear_seconds", str(val))
            if "guard_wall_strict" in patch:
                self._set_meta("guard_wall_strict", "true" if patch["guard_wall_strict"] else "false")
            if "ui_density" in patch and patch["ui_density"] in ("comfortable", "compact"):
                self._set_meta("ui_density", str(patch["ui_density"]))
            if "generator_preset" in patch and isinstance(patch["generator_preset"], dict):
                gp = dict(DEFAULT_GENERATOR_PRESET)
                raw = patch["generator_preset"]
                if raw.get("mode") in ("password", "passphrase", "pin", "token"):
                    gp["mode"] = raw["mode"]
                gp["length"] = max(4, min(128, int(raw.get("length", gp["length"]))))
                for bkey in ("use_lower", "use_upper", "use_digits", "use_symbols", "exclude_ambiguous", "capitalize", "include_number"):
                    if bkey in raw:
                        gp[bkey] = bool(raw[bkey])
                for nkey in ("min_lower", "min_upper", "min_digits", "min_symbols"):
                    if nkey in raw:
                        gp[nkey] = max(0, min(32, int(raw[nkey])))
                if "word_count" in raw:
                    gp["word_count"] = max(3, min(10, int(raw["word_count"])))
                if raw.get("separator") in ("-", ".", "_", " ", "/"):
                    gp["separator"] = raw["separator"]
                self._set_meta("generator_preset", json.dumps(gp))
                self.log_event("generator_preset_saved", f"Saved default generator recipe ({gp['mode']}, len {gp['length']}).")
            else:
                self.log_event("settings_updated", "Guard Wall & vault preferences updated.")
            return self.get_settings()

    def count_items(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM vault_items WHERE archived = 0").fetchone()
            return int(row["c"]) if row else 0

    def _normalize_payload(self, data: dict[str, Any], existing: dict[str, Any] | None = None) -> tuple[str, bool, bool, dict[str, Any]]:
        category = str(data.get("category", existing["category"] if existing else "login")).lower()
        if category not in VALID_CATEGORIES:
            category = "login"
        favorite = bool(data.get("favorite", existing["favorite"] if existing else False))
        archived = bool(data.get("archived", existing["archived"] if existing else False))
        title = str(data.get("title", existing["title"] if existing else "")).strip()
        if not title:
            raise ValueError("Item title is required.")

        now = utc_now()
        new_pw = str(data.get("password", existing.get("password", "") if existing else ""))
        old_pw = existing.get("password", "") if existing else ""
        pw_updated_at = (
            now
            if (existing is None or new_pw != old_pw)
            else existing.get("password_updated_at", existing.get("updated_at", now))
        )

        tags_raw = data.get("tags", existing.get("tags", []) if existing else [])
        if isinstance(tags_raw, str):
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
        else:
            tags = [str(t).strip() for t in tags_raw if str(t).strip()]

        payload = {
            "title": title,
            "category": category,
            "username": str(data.get("username", existing.get("username", "") if existing else "")).strip(),
            "password": new_pw,
            "url": str(data.get("url", existing.get("url", "") if existing else "")).strip(),
            "totp_secret": str(data.get("totp_secret", existing.get("totp_secret", "") if existing else "")).strip(),
            "notes": str(data.get("notes", existing.get("notes", "") if existing else "")),
            "card_holder": str(data.get("card_holder", existing.get("card_holder", "") if existing else "")).strip(),
            "card_number": str(data.get("card_number", existing.get("card_number", "") if existing else "")).strip(),
            "card_expiry": str(data.get("card_expiry", existing.get("card_expiry", "") if existing else "")).strip(),
            "card_cvv": str(data.get("card_cvv", existing.get("card_cvv", "") if existing else "")).strip(),
            "api_prefix": str(data.get("api_prefix", existing.get("api_prefix", "") if existing else "")).strip(),
            "passkey_rp_id": str(data.get("passkey_rp_id", existing.get("passkey_rp_id", "") if existing else "")).strip().lower(),
            "passkey_rp_name": str(data.get("passkey_rp_name", existing.get("passkey_rp_name", "") if existing else "")).strip(),
            "passkey_credential_id": str(data.get("passkey_credential_id", existing.get("passkey_credential_id", "") if existing else "")).strip(),
            "passkey_user_id": str(data.get("passkey_user_id", existing.get("passkey_user_id", "") if existing else "")).strip(),
            "passkey_user_name": str(data.get("passkey_user_name", existing.get("passkey_user_name", "") if existing else "")).strip(),
            "passkey_user_display_name": str(data.get("passkey_user_display_name", existing.get("passkey_user_display_name", "") if existing else "")).strip(),
            "passkey_private_key_pem": str(data.get("passkey_private_key_pem", existing.get("passkey_private_key_pem", "") if existing else "")),
            "passkey_public_key_spki": str(data.get("passkey_public_key_spki", existing.get("passkey_public_key_spki", "") if existing else "")).strip(),
            "passkey_sign_count": int(data.get("passkey_sign_count", existing.get("passkey_sign_count", 0) if existing else 0)),
            "tags": tags[:12],
            "password_updated_at": str(data.get("password_updated_at", pw_updated_at)),
        }
        return category, favorite, archived, payload

    def create_item(self, dek: bytes | bytearray, data: dict[str, Any]) -> dict[str, Any]:
        item_id = str(uuid.uuid4())
        category, favorite, archived, payload = self._normalize_payload(data)
        now = utc_now()
        nonce, ct = encrypt_json(dek, payload, _item_aad(item_id))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vault_items (id, category, favorite, archived, nonce, ciphertext, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (item_id, category, int(favorite), int(archived), nonce, ct, now, now),
            )
        self.log_event("item_created", f"Added encrypted {category} record.")
        return self._row_to_item(
            {
                "id": item_id,
                "category": category,
                "favorite": int(favorite),
                "archived": int(archived),
                "created_at": now,
                "updated_at": now,
            },
            payload,
        )

    def _row_to_item(self, row: Any, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "category": row["category"],
            "favorite": bool(row["favorite"]),
            "archived": bool(row["archived"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            **payload,
        }

    def list_items(self, dek: bytes | bytearray, *, include_archived: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM vault_items"
        if not include_archived:
            query += " WHERE archived = 0"
        query += " ORDER BY favorite DESC, updated_at DESC"
        with self._lock, self._connect() as conn:
            rows = conn.execute(query).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            payload = decrypt_json(dek, bytes(row["nonce"]), bytes(row["ciphertext"]), _item_aad(row["id"]))
            items.append(self._row_to_item(row, payload))
        return items

    def get_item(self, dek: bytes | bytearray, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM vault_items WHERE id = ?", (item_id,)).fetchone()
        if not row:
            return None
        payload = decrypt_json(dek, bytes(row["nonce"]), bytes(row["ciphertext"]), _item_aad(row["id"]))
        return self._row_to_item(row, payload)

    def update_item(self, dek: bytes | bytearray, item_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            existing = self.get_item(dek, item_id)
            if not existing:
                return None
            category, favorite, archived, payload = self._normalize_payload(patch, existing=existing)
            now = utc_now()
            nonce, ct = encrypt_json(dek, payload, _item_aad(item_id))
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE vault_items
                    SET category = ?, favorite = ?, archived = ?, nonce = ?, ciphertext = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (category, int(favorite), int(archived), nonce, ct, now, item_id),
                )
            self.log_event("item_updated", f"Updated encrypted {category} record.")
            return self._row_to_item(
                {
                    "id": item_id,
                    "category": category,
                    "favorite": int(favorite),
                    "archived": int(archived),
                    "created_at": existing["created_at"],
                    "updated_at": now,
                },
                payload,
            )

    def delete_item(self, item_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM vault_items WHERE id = ?", (item_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.log_event("item_deleted", "Permanently removed an encrypted vault record.")
        return deleted

    def export_encrypted_backup(
        self,
        dek: bytes | bytearray,
        backup_passphrase: str,
        kdf_params: KdfParams | None = None,
    ) -> dict[str, Any]:
        if len(backup_passphrase) < 8:
            raise ValueError("Backup passphrase must be at least 8 characters.")
        items = self.list_items(dek, include_archived=True)
        payload = {
            "exported_at": utc_now(),
            "settings": self.get_settings(),
            "items": items,
        }
        return encrypt_backup_bundle(payload, backup_passphrase, kdf_params)

    def save_backup_file(
        self,
        dek: bytes | bytearray,
        backup_passphrase: str,
        backups_dir: Path,
        kdf_params: KdfParams | None = None,
    ) -> dict[str, Any]:
        bundle = self.export_encrypted_backup(dek, backup_passphrase, kdf_params)
        backups_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        fname = f"casuallystored-backup-{stamp}.cstore"
        path = backups_dir / fname
        path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        self.log_event("backup_created", f"Saved encrypted backup {fname}.")
        return {"filename": fname, "size_bytes": path.stat().st_size, "created_at": utc_now()}

    def list_backups(self, backups_dir: Path) -> list[dict[str, Any]]:
        if not backups_dir.exists():
            return []
        files = sorted(backups_dir.glob("*.cstore"), key=lambda p: p.stat().st_mtime, reverse=True)
        out: list[dict[str, Any]] = []
        for p in files:
            st = p.stat()
            out.append({
                "filename": p.name,
                "size_bytes": st.st_size,
                "modified_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            })
        return out

    def import_encrypted_backup(
        self,
        dek: bytes | bytearray,
        bundle: dict[str, Any],
        backup_passphrase: str,
    ) -> dict[str, int]:
        data = decrypt_backup_bundle(bundle, backup_passphrase)
        items = data.get("items", [])
        if not isinstance(items, list):
            raise VaultCryptoError("Backup contains invalid items list.")
        imported = 0
        for raw in items:
            if not isinstance(raw, dict) or not raw.get("title"):
                continue
            self.create_item(dek, raw)
            imported += 1
        self.log_event("backup_restored", f"Imported {imported} encrypted item(s) from .cstore backup.")
        return {"imported": imported}

    def import_csv(self, dek: bytes | bytearray, csv_text: str) -> dict[str, int]:
        """Parse Chrome, Edge, Bitwarden, or generic CSV login exports into encrypted entries."""
        reader = csv.DictReader(io.StringIO(csv_text.strip()))
        if not reader.fieldnames:
            raise ValueError("CSV is empty or missing a header row.")
        imported = 0
        skipped = 0
        for row in reader:
            norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            title = norm.get("name") or norm.get("title") or norm.get("service") or norm.get("website") or ""
            url = norm.get("url") or norm.get("login_uri") or norm.get("uri") or ""
            username = norm.get("username") or norm.get("login_username") or norm.get("email") or ""
            password = norm.get("password") or norm.get("login_password") or ""
            notes = norm.get("note") or norm.get("notes") or ""
            totp = norm.get("login_totp") or norm.get("totp") or ""
            if not title and url:
                title = url.replace("https://", "").replace("http://", "").split("/")[0]
            if not title:
                skipped += 1
                continue
            self.create_item(
                dek,
                {
                    "title": title,
                    "category": "login",
                    "url": url,
                    "username": username,
                    "password": password,
                    "notes": notes,
                    "totp_secret": totp,
                    "tags": ["imported"],
                },
            )
            imported += 1
        self.log_event("csv_imported", f"Imported {imported} login(s) from CSV ({skipped} skipped).")
        return {"imported": imported, "skipped": skipped}

    def log_event(self, action: str, detail: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (action, detail, created_at) VALUES (?, ?, ?)",
                (action, detail, utc_now()),
            )

    def list_events(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, action, detail, created_at FROM audit_events ORDER BY id DESC LIMIT ?",
                (max(1, min(200, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]
