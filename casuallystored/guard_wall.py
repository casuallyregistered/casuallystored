"""Guard Wall session manager: lock/unlock, auto-lock idle timer, backoff, and key zeroing."""

from __future__ import annotations

import secrets
import threading
import time
from typing import Any

from casuallystored.crypto import KdfParams, VaultCryptoError, zero_bytes
from casuallystored.vault import VaultRepository


class GuardWallLockedError(Exception):
    """Raised when an operation requires an unlocked vault."""


class GuardWallRateLimitError(Exception):
    """Raised when repeated failed unlock attempts trigger cooldown."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"Too many failed attempts. Try again in {retry_after}s.")
        self.retry_after = retry_after


class GuardWallManager:
    """Manages vault unlock state, idle auto-lock, CSRF token, and memory scrubbing."""

    def __init__(
        self,
        repo: VaultRepository,
        *,
        kdf_params: KdfParams | None = None,
        max_failed_before_delay: int = 3,
    ) -> None:
        self.repo = repo
        self.kdf_params = kdf_params or KdfParams()
        self.max_failed_before_delay = max_failed_before_delay
        self._lock = threading.RLock()
        self._dek: bytearray | None = None
        self._unlocked_at: float | None = None
        self._last_activity: float | None = None
        self._failed_attempts: int = 0
        self._lockout_until: float = 0.0
        self.csrf_token: str = secrets.token_urlsafe(32)

    def _auto_lock_seconds(self) -> int:
        return max(60, int(self.repo.get_settings().get("auto_lock_minutes", 10)) * 60)

    def check_auto_lock(self, now: float | None = None) -> bool:
        """Lock the vault automatically if idle time exceeded the configured threshold."""
        with self._lock:
            if self._dek is None or self._last_activity is None:
                return False
            current = time.monotonic() if now is None else now
            if (current - self._last_activity) >= self._auto_lock_seconds():
                self._clear_key()
                self.repo.log_event("auto_locked", "Guard Wall locked the vault after inactivity timeout.")
                return True
            return False

    def _clear_key(self) -> None:
        zero_bytes(self._dek)
        self._dek = None
        self._unlocked_at = None
        self._last_activity = None

    def status(self, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            self.check_auto_lock(now)
            current = time.monotonic() if now is None else now
            initialized = self.repo.is_initialized()
            unlocked = self._dek is not None
            remaining = 0
            if unlocked and self._last_activity is not None:
                remaining = max(0, int(self._auto_lock_seconds() - (current - self._last_activity)))
            cooldown = max(0, int(self._lockout_until - current))
            return {
                "initialized": initialized,
                "unlocked": unlocked,
                "item_count": self.repo.count_items() if initialized else 0,
                "auto_lock_remaining_sec": remaining,
                "failed_attempts": self._failed_attempts,
                "cooldown_seconds": cooldown,
                "settings": self.repo.get_settings() if initialized else {
                    "auto_lock_minutes": 10,
                    "clipboard_clear_seconds": 30,
                    "guard_wall_strict": True,
                    "ui_density": "comfortable",
                },
            }

    def initialize(self, passphrase: str) -> dict[str, Any]:
        with self._lock:
            dek = self.repo.initialize(passphrase, self.kdf_params)
            self._clear_key()
            self._dek = dek
            now = time.monotonic()
            self._unlocked_at = now
            self._last_activity = now
            self._failed_attempts = 0
            self._lockout_until = 0.0
            return self.status(now)

    def unlock(self, passphrase: str, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            current = time.monotonic() if now is None else now
            if current < self._lockout_until:
                raise GuardWallRateLimitError(max(1, int(self._lockout_until - current)))
            try:
                dek = self.repo.verify_and_unwrap(passphrase)
            except VaultCryptoError:
                self._failed_attempts += 1
                if self._failed_attempts >= self.max_failed_before_delay:
                    delay = min(30, 2 ** (self._failed_attempts - self.max_failed_before_delay + 1))
                    self._lockout_until = current + delay
                self.repo.log_event("unlock_failed", f"Failed master passphrase attempt #{self._failed_attempts}.")
                raise
            self._clear_key()
            self._dek = dek
            self._unlocked_at = current
            self._last_activity = current
            self._failed_attempts = 0
            self._lockout_until = 0.0
            self.repo.log_event("vault_unlocked", "Guard Wall verified master passphrase and unlocked vault.")
            return self.status(current)

    def lock(self) -> dict[str, Any]:
        with self._lock:
            was_unlocked = self._dek is not None
            self._clear_key()
            if was_unlocked:
                self.repo.log_event("vault_locked", "Vault locked and encryption key zeroed in memory.")
            return self.status()

    def require_dek(self, now: float | None = None, *, touch: bool = True) -> bytearray:
        with self._lock:
            self.check_auto_lock(now)
            if self._dek is None:
                raise GuardWallLockedError("Vault is locked behind Guard Wall.")
            if touch:
                self._last_activity = time.monotonic() if now is None else now
            return self._dek

    def touch(self, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            self.require_dek(now, touch=True)
            return self.status(now)

    def rotate_passphrase(self, current_passphrase: str, new_passphrase: str, now: float | None = None) -> None:
        with self._lock:
            dek = self.require_dek(now)
            # Re-verify current passphrase before permitting rotation
            check = self.repo.verify_and_unwrap(current_passphrase)
            zero_bytes(check)
            self.repo.change_master_passphrase(dek, new_passphrase, self.kdf_params)
