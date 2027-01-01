"""Zero-knowledge Have I Been Pwned (HIBP) k-Anonymity breach checker.

Only the first 5 hex characters of SHA-1(password) are ever transmitted over HTTPS
with `Add-Padding: true`. Neither the plaintext password nor its full SHA-1 hash
ever leaves the local machine.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, Awaitable, Callable

import aiohttp


HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "CasuallyStored-LocalVault/1.0"

RangeFetcher = Callable[[str], Awaitable[str]]


def sha1_parts(password: str) -> tuple[str, str]:
    """Return (5-char uppercase SHA-1 prefix, 35-char uppercase suffix)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_hibp_range(body: str, suffix: str) -> int:
    """Match a 35-char SHA-1 suffix against HIBP range response lines."""
    target = suffix.upper()
    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 2:
            continue
        if parts[0].upper() == target:
            try:
                return int(parts[1])
            except ValueError:
                return 0
    return 0


async def _default_fetch_range(prefix: str, session: aiohttp.ClientSession) -> str:
    url = HIBP_RANGE_URL.format(prefix=prefix)
    headers = {
        "User-Agent": USER_AGENT,
        "Add-Padding": "true",
    }
    timeout = aiohttp.ClientTimeout(total=10)
    async with session.get(url, headers=headers, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HIBP service returned HTTP {resp.status}.")
        return await resp.text()


async def check_password_breach(
    password: str,
    *,
    fetcher: RangeFetcher | None = None,
) -> dict[str, Any]:
    """Check a single password against HIBP using k-Anonymity."""
    if not password:
        return {"breached": False, "count": 0, "prefix": ""}
    prefix, suffix = sha1_parts(password)
    if fetcher is not None:
        body = await fetcher(prefix)
    else:
        async with aiohttp.ClientSession() as session:
            body = await _default_fetch_range(prefix, session)
    count = parse_hibp_range(body, suffix)
    return {"breached": count > 0, "count": count, "prefix": prefix}


async def audit_vault_breaches(
    items: list[dict[str, Any]],
    *,
    fetcher: RangeFetcher | None = None,
) -> dict[str, Any]:
    """Deduplicate prefixes and check all active vault passwords via HIBP k-Anonymity."""
    active = [it for it in items if not it.get("archived") and (it.get("password") or "").strip()]
    if not active:
        return {"checked_items": 0, "checked_prefixes": 0, "breached_count": 0, "findings": []}

    item_hashes: list[tuple[dict[str, Any], str, str]] = []
    unique_prefixes: set[str] = set()
    for it in active:
        pref, suff = sha1_parts(it["password"])
        item_hashes.append((it, pref, suff))
        unique_prefixes.add(pref)

    prefix_cache: dict[str, str] = {}
    sem = asyncio.Semaphore(5)

    async def fetch_one(pref: str, session: aiohttp.ClientSession | None) -> None:
        async with sem:
            if fetcher is not None:
                prefix_cache[pref] = await fetcher(pref)
            else:
                assert session is not None
                prefix_cache[pref] = await _default_fetch_range(pref, session)

    if fetcher is not None:
        await asyncio.gather(*(fetch_one(p, None) for p in sorted(unique_prefixes)))
    else:
        async with aiohttp.ClientSession() as session:
            await asyncio.gather(*(fetch_one(p, session) for p in sorted(unique_prefixes)))

    findings: list[dict[str, Any]] = []
    for it, pref, suff in item_hashes:
        count = parse_hibp_range(prefix_cache.get(pref, ""), suff)
        if count > 0:
            findings.append({
                "id": it["id"],
                "title": it["title"],
                "category": it["category"],
                "username": it.get("username", ""),
                "url": it.get("url", ""),
                "breach_count": count,
                "reason": f"Exposed in {count:,} known data breach{'es' if count != 1 else ''} (HIBP).",
            })

    findings.sort(key=lambda f: f["breach_count"], reverse=True)
    return {
        "checked_items": len(active),
        "checked_prefixes": len(unique_prefixes),
        "breached_count": len(findings),
        "findings": findings,
    }
