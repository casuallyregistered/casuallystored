"""Configuration defaults for CasuallyStored."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AppConfig:
    root_dir: Path
    data_dir: Path
    backups_dir: Path
    db_path: Path
    host: str = "127.0.0.1"
    port: int = 8775
    scrypt_n: int = 2**15
    scrypt_r: int = 8
    scrypt_p: int = 1
    default_auto_lock_minutes: int = 10
    default_clipboard_clear_seconds: int = 30
    max_failed_attempts_before_delay: int = 3


def load_config(root_dir: Path | None = None) -> AppConfig:
    base = (root_dir or Path(__file__).resolve().parent.parent).resolve()
    data_dir = Path(os.environ.get("CASUALLYSTORED_DATA_DIR", base / "data"))
    backups_dir = Path(os.environ.get("CASUALLYSTORED_BACKUPS_DIR", base / "backups"))
    data_dir.mkdir(parents=True, exist_ok=True)
    backups_dir.mkdir(parents=True, exist_ok=True)
    port = int(os.environ.get("CASUALLYSTORED_PORT", "8775"))
    # Strictly bind localhost by default; disallow accidental 0.0.0.0 exposure
    host = os.environ.get("CASUALLYSTORED_HOST", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost", "::1"):
        host = "127.0.0.1"
    return AppConfig(
        root_dir=base,
        data_dir=data_dir,
        backups_dir=backups_dir,
        db_path=data_dir / "casuallystored.db",
        host=host,
        port=port,
    )
