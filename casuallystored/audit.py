"""Local in-memory Guard Wall security auditor."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from casuallystored.generator import score_password


STALE_DAYS = 180


def run_security_audit(items: list[dict[str, Any]], *, now: datetime | None = None) -> dict[str, Any]:
    """Audit decrypted vault items entirely in memory and produce a 0-100 Guard Wall score."""
    current_time = now or datetime.now(timezone.utc)
    active_items = [it for it in items if not it.get("archived")]
    password_items = [it for it in active_items if (it.get("password") or "").strip()]

    weak_findings: list[dict[str, Any]] = []
    reused_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    stale_findings: list[dict[str, Any]] = []
    http_findings: list[dict[str, Any]] = []
    no_2fa_findings: list[dict[str, Any]] = []

    for item in password_items:
        pw = item.get("password", "")
        analysis = score_password(pw)
        summary = {
            "id": item["id"],
            "title": item["title"],
            "category": item["category"],
            "username": item.get("username", ""),
            "url": item.get("url", ""),
        }
        if analysis["tier"] in ("weak", "fair"):
            weak_findings.append({
                **summary,
                "tier": analysis["tier"],
                "entropy_bits": analysis["entropy_bits"],
                "reason": analysis["warnings"][0] if analysis["warnings"] else "Low password entropy.",
            })

        reused_groups[pw].append(summary)

        updated_raw = item.get("password_updated_at") or item.get("updated_at")
        if updated_raw:
            try:
                updated_dt = datetime.fromisoformat(updated_raw.replace("Z", "+00:00"))
                age_days = (current_time - updated_dt).days
                if age_days >= STALE_DAYS:
                    stale_findings.append({**summary, "age_days": age_days})
            except ValueError:
                pass

        url = (item.get("url") or "").strip()
        if url.lower().startswith("http://") and not url.lower().startswith(("http://127.0.0.1", "http://localhost")):
            http_findings.append({**summary, "url": url})

        if item.get("category") == "login" and not (item.get("totp_secret") or "").strip():
            no_2fa_findings.append(summary)

    reused_findings: list[dict[str, Any]] = []
    for _pw, group in reused_groups.items():
        if len(group) > 1:
            for entry in group:
                reused_findings.append({**entry, "reuse_count": len(group)})

    # Score calculation (starts at 100; weighted deductions scaled cleanly)
    if not active_items:
        score = 100
        status = "ready"
    else:
        penalty = 0
        penalty += min(40, len(weak_findings) * 12)
        penalty += min(30, len(reused_findings) * 9)
        penalty += min(15, len(stale_findings) * 4)
        penalty += min(10, len(http_findings) * 5)
        penalty += min(5, len(no_2fa_findings) * 1)
        score = max(0, 100 - penalty)
        if score >= 85:
            status = "strong"
        elif score >= 60:
            status = "fair"
        else:
            status = "attention"

    return {
        "score": score,
        "status": status,
        "total_items": len(active_items),
        "password_items": len(password_items),
        "counts": {
            "weak": len(weak_findings),
            "reused": len(reused_findings),
            "stale": len(stale_findings),
            "http": len(http_findings),
            "missing_2fa": len(no_2fa_findings),
        },
        "findings": {
            "weak": weak_findings,
            "reused": reused_findings,
            "stale": stale_findings,
            "http": http_findings,
            "missing_2fa": no_2fa_findings,
        },
    }
