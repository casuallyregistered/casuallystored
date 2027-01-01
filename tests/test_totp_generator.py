"""Automated tests for RFC 6238 TOTP & CSPRNG password generator."""

from __future__ import annotations

import base64
import pytest

from casuallystored.generator import generate_secret, score_password
from casuallystored.totp import generate_totp, parse_otpauth_uri


def test_rfc6238_sha1_test_vector() -> None:
    # RFC 6238 official SHA-1 test secret: ASCII "12345678901234567890" -> Base32
    secret_b32 = base64.b32encode(b"12345678901234567890").decode("ascii")
    res = generate_totp(secret_b32, timestamp=59, digits=8, period=30, algorithm="SHA1")
    assert res["code"] == "94287082"

    res2 = generate_totp(secret_b32, timestamp=1111111109, digits=8, period=30, algorithm="SHA1")
    assert res2["code"] == "07081804"


def test_parse_otpauth_uri() -> None:
    uri = "otpauth://totp/GitHub:casuallyregistered?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30"
    cfg = parse_otpauth_uri(uri)
    assert cfg.issuer == "GitHub"
    assert cfg.account == "casuallyregistered"
    assert cfg.secret == "JBSWY3DPEHPK3PXP"
    out = generate_totp(uri, timestamp=1700000000)
    assert len(out["code"]) == 6
    assert " " in out["formatted"]


def test_generator_modes_and_constraints() -> None:
    pw = generate_secret(mode="password", length=24, exclude_ambiguous=True)
    assert len(pw["value"]) == 24
    assert not any(c in "Il1O0" for c in pw["value"])
    assert pw["analysis"]["tier"] in ("good", "excellent")

    phrase = generate_secret(mode="passphrase", word_count=5, separator="-")
    assert len(phrase["value"].split("-")) == 5

    pin = generate_secret(mode="pin", length=6)
    assert len(pin["value"]) == 6 and pin["value"].isdigit()

    tok = generate_secret(mode="token", length=24)
    assert tok["value"].startswith("cs_")


def test_weak_password_scoring() -> None:
    weak = score_password("password")
    assert weak["tier"] == "weak"
    assert weak["warnings"]

    strong = score_password("Timber-74-Copper-Anvil-Harbor!")
    assert strong["tier"] == "excellent"
    assert strong["score"] >= 85
