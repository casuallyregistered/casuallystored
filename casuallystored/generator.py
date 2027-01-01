"""Cryptographically secure password, passphrase, PIN & API token generator + entropy scorer."""

from __future__ import annotations

import math
import secrets
import string
from typing import Any


LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?"
AMBIGUOUS = set("Il1O0|`'\"")

# Clean, memorable workshop-friendly wordlist for offline passphrases (128 crisp words = 7 bits/word)
WORDLIST = [
    "acorn", "amber", "anchor", "anise", "anvil", "apron", "arbor", "aspen",
    "atlas", "badge", "basil", "bench", "berry", "birch", "blade", "bloom",
    "board", "bough", "brace", "brass", "bread", "brick", "brook", "brush",
    "cabin", "cairn", "camel", "canal", "canoe", "cedar", "chalk", "charm",
    "chime", "cider", "clasp", "clay", "cliff", "clock", "cloth", "cloud",
    "clover", "cobalt", "copper", "coral", "cork", "craft", "crane", "creek",
    "crest", "crisp", "crown", "daisy", "delta", "depot", "dowel", "draft",
    "drift", "easel", "ember", "fable", "ferry", "field", "finch", "flint",
    "flora", "flute", "forge", "frame", "frost", "gable", "gauge", "glade",
    "grain", "grove", "harbor", "hasp", "hazel", "hearth", "heron", "hinge",
    "holly", "honey", "index", "ivory", "jasper", "juniper", "kayak", "kettle",
    "kiln", "knoll", "label", "larch", "latch", "laurel", "ledger", "lemon",
    "linen", "lodge", "lofty", "maple", "marsh", "meadow", "melon", "milled",
    "mortar", "mossy", "mural", "nutmeg", "oaken", "ochre", "olive", "orbit",
    "otter", "panel", "paper", "patch", "pebble", "pedal", "penny", "perch",
    "petal", "pillar", "pine", "plumb", "plume", "pocket", "poplar", "porch",
]

COMMON_WEAK = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "monkey", "dragon", "iloveyou",
    "passw0rd", "qwerty123", "111111", "000000", "password1", "changeme",
    "root", "test", "testing", "guest", "master", "secret",
}


def score_password(password: str) -> dict[str, Any]:
    """Compute realistic entropy bits, strength tier, and actionable notes."""
    if not password:
        return {
            "entropy_bits": 0.0,
            "score": 0,
            "tier": "empty",
            "label": "Empty",
            "crack_time": "Instant",
            "warnings": ["Password is empty."],
        }

    low = password.lower().strip()
    warnings: list[str] = []

    has_lower = any(c in LOWER for c in password)
    has_upper = any(c in UPPER for c in password)
    has_digit = any(c in DIGITS for c in password)
    has_sym = any(c not in LOWER and c not in UPPER and c not in DIGITS for c in password)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_sym:
        pool += 32

    entropy = len(password) * math.log2(max(pool, 2))

    # Penalize obvious patterns & common passwords
    if low in COMMON_WEAK:
        entropy = min(entropy, 12.0)
        warnings.append("Commonly breached password.")
    if len(set(password)) <= max(2, len(password) // 4):
        entropy *= 0.45
        warnings.append("Too many repeated characters.")
    if password.isdigit() and len(password) < 10:
        warnings.append("Numeric-only passwords are easy to brute-force.")
    if len(password) < 12:
        warnings.append("Use at least 12 characters for stronger protection.")

    entropy = round(max(0.0, entropy), 1)
    if entropy < 36:
        tier, label, score = "weak", "Weak", min(30, int(entropy))
    elif entropy < 56:
        tier, label, score = "fair", "Fair", min(58, int(entropy))
    elif entropy < 78:
        tier, label, score = "good", "Strong", min(82, int(entropy + 5))
    else:
        tier, label, score = "excellent", "Vault-grade", min(100, int(min(100, entropy + 12)))

    return {
        "entropy_bits": entropy,
        "score": score,
        "tier": tier,
        "label": label,
        "crack_time": _estimate_crack_time(entropy),
        "warnings": warnings,
    }


def _estimate_crack_time(entropy_bits: float) -> str:
    # Assume 1e10 offline guesses/sec (fast GPU cluster against weak hash)
    guesses = 2 ** min(entropy_bits, 128)
    secs = guesses / 1e10
    if secs < 1:
        return "Instant"
    if secs < 60:
        return f"{int(secs)} sec"
    if secs < 3600:
        return f"{int(secs // 60)} min"
    if secs < 86400:
        return f"{int(secs // 3600)} hours"
    if secs < 86400 * 365:
        return f"{int(secs // 86400)} days"
    years = secs / (86400 * 365)
    if years < 1000:
        return f"{int(years):,} years"
    if years < 1_000_000:
        return f"{int(years // 1000):,}k years"
    return "Centuries+"


def generate_secret(
    *,
    mode: str = "password",
    length: int = 20,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    min_lower: int = 1,
    min_upper: int = 1,
    min_digits: int = 1,
    min_symbols: int = 1,
    exclude_ambiguous: bool = True,
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> dict[str, Any]:
    """Generate a random password, passphrase, PIN, or hex/API token."""
    mode = (mode or "password").lower()

    if mode == "pin":
        pin_len = max(4, min(16, int(length)))
        value = "".join(secrets.choice(DIGITS) for _ in range(pin_len))
        return {"value": value, "mode": mode, "analysis": score_password(value)}

    if mode == "token":
        n_bytes = max(16, min(64, int(length)))
        value = f"cs_{secrets.token_urlsafe(n_bytes)}"
        return {"value": value, "mode": mode, "analysis": score_password(value)}

    if mode == "passphrase":
        count = max(3, min(10, int(word_count)))
        sep = (separator if separator in ("-", ".", "_", " ", "/") else "-")
        words = [secrets.choice(WORDLIST) for _ in range(count)]
        if capitalize:
            words = [w.capitalize() for w in words]
        if include_number:
            idx = secrets.randbelow(len(words))
            words[idx] = f"{words[idx]}{secrets.randbelow(90) + 10}"
        value = sep.join(words)
        bits = round(count * math.log2(len(WORDLIST)) + (math.log2(90) if include_number else 0.0), 1)
        analysis = score_password(value)
        analysis["entropy_bits"] = max(analysis["entropy_bits"], bits)
        return {"value": value, "mode": mode, "analysis": analysis}

    # Default: strong random password honoring exact per-class minimums
    def _clean(pool: str) -> str:
        return "".join(c for c in pool if c not in AMBIGUOUS) if exclude_ambiguous else pool

    class_specs: list[tuple[str, int]] = []
    if use_lower:
        class_specs.append((_clean(LOWER), max(0, int(min_lower))))
    if use_upper:
        class_specs.append((_clean(UPPER), max(0, int(min_upper))))
    if use_digits:
        class_specs.append((_clean(DIGITS), max(0, int(min_digits))))
    if use_symbols:
        class_specs.append((_clean(SYMBOLS), max(0, int(min_symbols))))
    if not class_specs:
        class_specs = [(_clean(LOWER), 1), (_clean(UPPER), 1), (_clean(DIGITS), 1)]

    class_specs = [(pool, req) for pool, req in class_specs if pool]
    required_total = sum(req for _, req in class_specs)
    pw_len = max(8, min(128, max(int(length), required_total)))

    alphabet = "".join(pool for pool, _ in class_specs)
    chars: list[str] = []
    for pool, req in class_specs:
        for _ in range(req):
            chars.append(secrets.choice(pool))
    while len(chars) < pw_len:
        chars.append(secrets.choice(alphabet))

    # Fisher-Yates shuffle with CSPRNG
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    value = "".join(chars)
    return {"value": value, "mode": "password", "analysis": score_password(value)}
