"""Automated tests for HIBP k-Anonymity breach checker, exact generator minimums, and saved presets."""

from __future__ import annotations

import asyncio
from pathlib import Path

from casuallystored.breach import audit_vault_breaches, check_password_breach, sha1_parts
from casuallystored.crypto import KdfParams
from casuallystored.generator import DIGITS, LOWER, SYMBOLS, UPPER, generate_secret
from casuallystored.vault import VaultRepository

FAST_KDF = KdfParams(n=2**12, r=8, p=1)


def test_hibp_kanonymity_prefix_only_and_breach_detection() -> None:
    seen_prefixes: list[str] = []
    pw_prefix, pw_suffix = sha1_parts("password")
    assert pw_prefix == "5BAA6"
    assert len(pw_suffix) == 35

    async def fake_fetcher(prefix: str) -> str:
        assert len(prefix) == 5, "Only 5-char SHA-1 prefix may ever be transmitted!"
        seen_prefixes.append(prefix)
        if prefix == pw_prefix:
            return f"00000000000000000000000000000000000:0\n{pw_suffix}:9659365\n"
        return "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"

    leaked = asyncio.run(check_password_breach("password", fetcher=fake_fetcher))
    assert leaked["breached"] is True
    assert leaked["count"] == 9659365
    assert seen_prefixes == ["5BAA6"]

    safe = asyncio.run(check_password_breach("Unique-Timber-94-Copper-Vault!", fetcher=fake_fetcher))
    assert safe["breached"] is False
    assert safe["count"] == 0

    audit = asyncio.run(
        audit_vault_breaches(
            [
                {"id": "1", "title": "OldLogin", "category": "login", "password": "password", "archived": False},
                {"id": "2", "title": "SafeLogin", "category": "login", "password": "Unique-Timber-94-Copper-Vault!", "archived": False},
            ],
            fetcher=fake_fetcher,
        )
    )
    assert audit["checked_items"] == 2
    assert audit["breached_count"] == 1
    assert audit["findings"][0]["title"] == "OldLogin"
    assert audit["findings"][0]["breach_count"] == 9659365


def test_generator_enforces_exact_minimums() -> None:
    res = generate_secret(
        mode="password",
        length=18,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        min_upper=5,
        min_lower=4,
        min_digits=4,
        min_symbols=3,
        exclude_ambiguous=True,
    )
    val = res["value"]
    assert len(val) == 18
    assert sum(1 for c in val if c in UPPER) >= 5
    assert sum(1 for c in val if c in LOWER) >= 4
    assert sum(1 for c in val if c in DIGITS) >= 4
    assert sum(1 for c in val if c in SYMBOLS) >= 3


def test_generator_preset_persists_in_vault_settings(tmp_path: Path) -> None:
    repo = VaultRepository(tmp_path / "preset.db")
    repo.initialize("PresetMasterPass#2027", FAST_KDF)
    updated = repo.update_settings({
        "generator_preset": {
            "mode": "password",
            "length": 24,
            "min_upper": 6,
            "min_lower": 6,
            "min_digits": 4,
            "min_symbols": 4,
            "exclude_ambiguous": False,
        }
    })
    gp = updated["generator_preset"]
    assert gp["length"] == 24
    assert gp["min_upper"] == 6
    assert gp["min_symbols"] == 4
    assert gp["exclude_ambiguous"] is False
    # Re-read from SQLite
    reloaded = repo.get_settings()["generator_preset"]
    assert reloaded["length"] == 24 and reloaded["min_upper"] == 6
