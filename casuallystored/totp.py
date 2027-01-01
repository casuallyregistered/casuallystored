"""RFC 6238 TOTP (2FA) generator and otpauth:// URI parser."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlparse


ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


@dataclass(frozen=True)
class TotpConfig:
    secret: str
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    issuer: str = ""
    account: str = ""


def normalize_secret(raw: str) -> str:
    """Accept raw Base32 secrets or otpauth:// URIs and return normalized Base32."""
    cleaned = raw.strip()
    if cleaned.lower().startswith("otpauth://"):
        return parse_otpauth_uri(cleaned).secret
    return "".join(cleaned.upper().split()).replace("-", "")


def parse_otpauth_uri(uri: str) -> TotpConfig:
    """Parse an otpauth://totp/... URI into a TotpConfig."""
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp/ URIs are supported.")
    params = parse_qs(parsed.query)
    secret_list = params.get("secret")
    if not secret_list or not secret_list[0].strip():
        raise ValueError("Missing secret parameter in otpauth URI.")
    secret = "".join(secret_list[0].upper().split()).replace("-", "")
    digits = int(params.get("digits", ["6"])[0])
    period = int(params.get("period", ["30"])[0])
    algorithm = params.get("algorithm", ["SHA1"])[0].upper()
    if digits not in (6, 7, 8):
        raise ValueError("TOTP digits must be 6, 7, or 8.")
    if period < 5 or period > 300:
        raise ValueError("TOTP period must be between 5 and 300 seconds.")
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported TOTP algorithm: {algorithm}")

    label = unquote(parsed.path.lstrip("/"))
    issuer = params.get("issuer", [""])[0].strip()
    account = label
    if ":" in label:
        label_issuer, label_account = label.split(":", 1)
        if not issuer:
            issuer = label_issuer.strip()
        account = label_account.strip()

    # Validate Base32 decodes cleanly
    _decode_base32(secret)
    return TotpConfig(
        secret=secret,
        digits=digits,
        period=period,
        algorithm=algorithm,
        issuer=issuer,
        account=account,
    )


def _decode_base32(secret: str) -> bytes:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    try:
        return base64.b32decode(padded.encode("ascii"), casefold=True)
    except Exception as exc:
        raise ValueError("Invalid Base32 TOTP secret.") from exc


def generate_totp(
    secret_or_uri: str,
    *,
    timestamp: float | None = None,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> dict[str, object]:
    """Generate a current RFC 6238 TOTP code along with remaining validity seconds."""
    raw = secret_or_uri.strip()
    if raw.lower().startswith("otpauth://"):
        cfg = parse_otpauth_uri(raw)
        secret = cfg.secret
        digits = cfg.digits
        period = cfg.period
        algorithm = cfg.algorithm
    else:
        secret = normalize_secret(raw)
        algorithm = algorithm.upper()
        if algorithm not in ALGORITHMS:
            raise ValueError(f"Unsupported TOTP algorithm: {algorithm}")

    key = _decode_base32(secret)
    now = time.time() if timestamp is None else float(timestamp)
    counter = int(now // period)
    remaining = int(period - (now % period))
    if remaining == 0:
        remaining = period

    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10**digits)).zfill(digits)
    return {
        "code": code,
        "formatted": f"{code[: digits // 2]} {code[digits // 2 :]}",
        "remaining": remaining,
        "period": period,
        "digits": digits,
        "algorithm": algorithm,
    }
