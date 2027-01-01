"""Localhost-only aiohttp studio server for CasuallyStored."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

from urllib.parse import urlparse

from aiohttp import web

from casuallystored import __version__
from casuallystored.audit import run_security_audit
from casuallystored.breach import audit_vault_breaches, check_password_breach
from casuallystored.config import AppConfig
from casuallystored.crypto import VaultCryptoError
from casuallystored.generator import generate_secret, score_password
from casuallystored.guard_wall import (
    GuardWallLockedError,
    GuardWallManager,
    GuardWallRateLimitError,
)
from casuallystored.passkeys import create_passkey_credential, sign_passkey_assertion
from casuallystored.totp import generate_totp
from casuallystored.vault import VaultRepository


STATIC_DIR = Path(__file__).parent / "static"

CONFIG_KEY = web.AppKey("config", AppConfig)
REPO_KEY = web.AppKey("repo", VaultRepository)
WALL_KEY = web.AppKey("guard_wall", GuardWallManager)


def _json_error(message: str, status: int = 400, **extra: Any) -> web.Response:
    return web.json_response({"error": message, **extra}, status=status)


def _is_extension_origin(origin: str) -> bool:
    low = origin.lower().strip()
    return low.startswith(("chrome-extension://", "extension://", "moz-extension://"))


def _host_matches(target_host: str, item_url: str, item_rp_id: str = "") -> bool:
    th = target_host.lower().lstrip("www.")
    if not th:
        return False
    if item_rp_id:
        rp = item_rp_id.lower().lstrip("www.")
        if th == rp or th.endswith("." + rp):
            return True
    if not item_url:
        return False
    parsed = urlparse(item_url if "://" in item_url else f"https://{item_url}")
    ih = (parsed.hostname or "").lower().lstrip("www.")
    if not ih:
        return False
    return th == ih or th.endswith("." + ih) or ih.endswith("." + th)


def _enrich_item(item: dict[str, Any]) -> dict[str, Any]:
    out = dict(item)
    # Never expose raw passkey private key PEM to UI/extension list responses
    out.pop("passkey_private_key_pem", None)
    pw = item.get("password", "")
    out["strength"] = score_password(pw) if pw else None
    totp_raw = (item.get("totp_secret") or "").strip()
    if totp_raw:
        try:
            out["totp"] = generate_totp(totp_raw)
        except ValueError:
            out["totp"] = {"error": "Invalid TOTP secret"}
    else:
        out["totp"] = None
    return out


def create_app(
    config: AppConfig,
    *,
    repo: VaultRepository | None = None,
    guard_wall: GuardWallManager | None = None,
) -> web.Application:
    repository = repo or VaultRepository(config.db_path)
    wall = guard_wall or GuardWallManager(repository)

    @web.middleware
    async def security_headers_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
        origin = request.headers.get("Origin", "")
        allow_cors = _is_extension_origin(origin)

        # Handle browser extension CORS preflight cleanly
        if request.method == "OPTIONS" and request.path.startswith("/api/"):
            resp = web.Response(status=204)
            if allow_cors:
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
                resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-CasuallyStored-CSRF"
                resp.headers["Access-Control-Max-Age"] = "600"
            return resp

        # Enforce CSRF on state-changing API requests
        if request.path.startswith("/api/") and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            supplied = request.headers.get("X-CasuallyStored-CSRF", "")
            if not supplied or not secrets.compare_digest(supplied, wall.csrf_token):
                resp = _json_error("Invalid or missing CSRF token.", status=403)
                resp.headers["Cache-Control"] = "no-store"
                if allow_cors:
                    resp.headers["Access-Control-Allow-Origin"] = origin
                return resp

        try:
            resp = await handler(request)
        except GuardWallLockedError as exc:
            resp = _json_error(str(exc), status=423, locked=True)
        except GuardWallRateLimitError as exc:
            resp = _json_error(str(exc), status=429, retry_after=exc.retry_after)
        except VaultCryptoError as exc:
            resp = _json_error(str(exc), status=401)
        except ValueError as exc:
            resp = _json_error(str(exc), status=400)

        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if allow_cors:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return resp

    app = web.Application(middlewares=[security_headers_middleware], client_max_size=8 * 1024 * 1024)
    app[CONFIG_KEY] = config
    app[REPO_KEY] = repository
    app[WALL_KEY] = wall

    async def read_json(request: web.Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception as exc:
            raise ValueError("Invalid JSON request body.") from exc
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object.")
        return body

    # --- Static SPA ---
    async def handle_index(_request: web.Request) -> web.StreamResponse:
        return web.FileResponse(STATIC_DIR / "index.html")

    # --- Guard Wall & Session ---
    async def handle_bootstrap(_request: web.Request) -> web.Response:
        return web.json_response({
            "version": __version__,
            "csrf_token": wall.csrf_token,
            "guard_wall": wall.status(),
        })

    async def handle_status(_request: web.Request) -> web.Response:
        return web.json_response(wall.status())

    async def handle_init(request: web.Request) -> web.Response:
        data = await read_json(request)
        passphrase = str(data.get("passphrase", ""))
        status = wall.initialize(passphrase)
        return web.json_response({"ok": True, "guard_wall": status}, status=201)

    async def handle_unlock(request: web.Request) -> web.Response:
        data = await read_json(request)
        passphrase = str(data.get("passphrase", ""))
        status = wall.unlock(passphrase)
        hibp_cache["report"] = None
        return web.json_response({"ok": True, "guard_wall": status})

    hibp_cache: dict[str, Any] = {"report": None}

    def _prune_hibp_item(item_id: str) -> None:
        rep = hibp_cache["report"]
        if not rep:
            return
        findings = [f for f in rep.get("findings", []) if f.get("id") != item_id]
        if len(findings) != len(rep.get("findings", [])):
            rep["findings"] = findings
            rep["breached_count"] = len(findings)

    async def handle_lock(_request: web.Request) -> web.Response:
        hibp_cache["report"] = None
        status = wall.lock()
        return web.json_response({"ok": True, "guard_wall": status})

    async def handle_touch(_request: web.Request) -> web.Response:
        status = wall.touch()
        return web.json_response({"ok": True, "guard_wall": status})

    async def handle_rotate_passphrase(request: web.Request) -> web.Response:
        data = await read_json(request)
        current_pw = str(data.get("current_passphrase", ""))
        new_pw = str(data.get("new_passphrase", ""))
        wall.rotate_passphrase(current_pw, new_pw)
        return web.json_response({"ok": True})

    # --- Vault Items ---
    async def handle_list_items(request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=False)
        include_archived = request.query.get("include_archived", "0") in ("1", "true", "yes")
        items = [_enrich_item(it) for it in repository.list_items(dek, include_archived=include_archived)]
        return web.json_response({"items": items, "guard_wall": wall.status()})

    async def handle_create_item(request: web.Request) -> web.Response:
        dek = wall.require_dek()
        data = await read_json(request)
        created = repository.create_item(dek, data)
        return web.json_response({"item": _enrich_item(created)}, status=201)

    async def handle_update_item(request: web.Request) -> web.Response:
        dek = wall.require_dek()
        item_id = request.match_info["id"]
        data = await read_json(request)
        updated = repository.update_item(dek, item_id, data)
        if not updated:
            return _json_error("Item not found.", status=404)
        if "password" in data and hibp_cache["report"]:
            _prune_hibp_item(item_id)
        return web.json_response({"item": _enrich_item(updated)})

    async def handle_delete_item(request: web.Request) -> web.Response:
        wall.require_dek()
        item_id = request.match_info["id"]
        if not repository.delete_item(item_id):
            return _json_error("Item not found.", status=404)
        _prune_hibp_item(item_id)
        return web.json_response({"ok": True})

    # --- Generator, Scorer & TOTP ---
    async def handle_generate(request: web.Request) -> web.Response:
        data = await read_json(request)
        result = generate_secret(
            mode=str(data.get("mode", "password")),
            length=int(data.get("length", 20)),
            use_lower=bool(data.get("use_lower", True)),
            use_upper=bool(data.get("use_upper", True)),
            use_digits=bool(data.get("use_digits", True)),
            use_symbols=bool(data.get("use_symbols", True)),
            min_lower=int(data.get("min_lower", 1)),
            min_upper=int(data.get("min_upper", 1)),
            min_digits=int(data.get("min_digits", 1)),
            min_symbols=int(data.get("min_symbols", 1)),
            exclude_ambiguous=bool(data.get("exclude_ambiguous", True)),
            word_count=int(data.get("word_count", 5)),
            separator=str(data.get("separator", "-")),
            capitalize=bool(data.get("capitalize", True)),
            include_number=bool(data.get("include_number", True)),
        )
        return web.json_response(result)

    async def handle_breach_check(request: web.Request) -> web.Response:
        wall.require_dek()
        data = await read_json(request)
        pw = str(data.get("password", ""))
        if not pw:
            raise ValueError("Password is required to check against HIBP.")
        try:
            res = await check_password_breach(pw)
        except Exception as exc:
            return _json_error(f"Could not reach Have I Been Pwned: {exc}", status=502)
        return web.json_response(res)

    async def handle_breach_audit(_request: web.Request) -> web.Response:
        dek = wall.require_dek()
        items = repository.list_items(dek, include_archived=False)
        try:
            res = await audit_vault_breaches(items)
        except Exception as exc:
            return _json_error(f"Could not reach Have I Been Pwned: {exc}", status=502)
        hibp_cache["report"] = res
        repository.log_event(
            "hibp_breach_scan",
            f"Scanned {res['checked_items']} password(s) via k-Anonymity ({res['breached_count']} leaked).",
        )
        return web.json_response(res)

    async def handle_score(request: web.Request) -> web.Response:
        data = await read_json(request)
        return web.json_response(score_password(str(data.get("password", ""))))

    async def handle_totp_preview(request: web.Request) -> web.Response:
        wall.require_dek()
        data = await read_json(request)
        secret = str(data.get("secret", "")).strip()
        if not secret:
            raise ValueError("TOTP secret is required.")
        return web.json_response(generate_totp(secret))

    # --- Guard Wall Audit & Settings ---
    async def handle_audit(_request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=False)
        items = repository.list_items(dek, include_archived=False)
        report = run_security_audit(items)
        report["hibp_report"] = hibp_cache["report"]
        return web.json_response(report)

    async def handle_get_settings(_request: web.Request) -> web.Response:
        wall.require_dek(touch=False)
        return web.json_response({"settings": repository.get_settings()})

    async def handle_update_settings(request: web.Request) -> web.Response:
        wall.require_dek(touch=True)
        data = await read_json(request)
        updated = repository.update_settings(data)
        return web.json_response({"settings": updated, "guard_wall": wall.status()})

    async def handle_events(_request: web.Request) -> web.Response:
        wall.require_dek(touch=False)
        return web.json_response({"events": repository.list_events(limit=50)})

    # --- Encrypted Backups & CSV Import ---
    async def handle_list_backups(_request: web.Request) -> web.Response:
        wall.require_dek(touch=False)
        return web.json_response({"backups": repository.list_backups(config.backups_dir)})

    async def handle_create_backup(request: web.Request) -> web.Response:
        dek = wall.require_dek()
        data = await read_json(request)
        passphrase = str(data.get("passphrase", ""))
        info = repository.save_backup_file(dek, passphrase, config.backups_dir, wall.kdf_params)
        bundle = json.loads((config.backups_dir / info["filename"]).read_text(encoding="utf-8"))
        return web.json_response({"backup": info, "bundle": bundle}, status=201)

    async def handle_restore_backup(request: web.Request) -> web.Response:
        dek = wall.require_dek()
        data = await read_json(request)
        passphrase = str(data.get("passphrase", ""))
        bundle = data.get("bundle")
        filename = data.get("filename")
        if bundle is None and filename:
            safe_name = Path(str(filename)).name
            target = config.backups_dir / safe_name
            if not target.exists():
                return _json_error("Backup file not found.", status=404)
            bundle = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(bundle, dict):
            raise ValueError("Provide either a .cstore backup bundle or backup filename.")
        res = repository.import_encrypted_backup(dek, bundle, passphrase)
        return web.json_response({"ok": True, **res})

    async def handle_import_csv(request: web.Request) -> web.Response:
        dek = wall.require_dek()
        data = await read_json(request)
        csv_text = str(data.get("csv_text", ""))
        res = repository.import_csv(dek, csv_text)
        return web.json_response({"ok": True, **res})

    # --- Browser Extension Domain Match & WebAuthn Passkeys ---
    async def handle_match_domain(request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=False)
        raw_url = request.query.get("url", "").strip()
        host = request.query.get("host", "").strip().lower()
        if not host and raw_url:
            host = (urlparse(raw_url if "://" in raw_url else f"https://{raw_url}").hostname or "").lower()
        items = repository.list_items(dek, include_archived=False)
        matched = [
            _enrich_item(it)
            for it in items
            if _host_matches(host, it.get("url", ""), it.get("passkey_rp_id", ""))
        ]
        return web.json_response({"host": host, "items": matched, "guard_wall": wall.status()})

    async def handle_passkey_create(request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=True)
        data = await read_json(request)
        vault_fields, credential = create_passkey_credential(
            rp_id=str(data.get("rp_id", "")),
            rp_name=str(data.get("rp_name", "")),
            origin=str(data.get("origin", "")),
            challenge_b64u=str(data.get("challenge", "")),
            user_id_b64u=str(data.get("user_id", "")),
            user_name=str(data.get("user_name", "")),
            user_display_name=str(data.get("user_display_name", "")),
        )
        created = repository.create_item(dek, vault_fields)
        repository.log_event("passkey_created", f"Created ES256 passkey for {vault_fields['passkey_rp_id']}.")
        return web.json_response({"item": _enrich_item(created), "credential": credential}, status=201)

    async def handle_passkey_list_for_rp(request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=False)
        rp_id = request.query.get("rp_id", "").strip().lower()
        allow_ids = {x.strip() for x in request.query.get("allow_ids", "").split(",") if x.strip()}
        items = repository.list_items(dek, include_archived=False)
        matches = []
        for it in items:
            if it.get("category") != "passkey" or not it.get("passkey_credential_id"):
                continue
            item_rp = str(it.get("passkey_rp_id", "")).lower()
            if rp_id and not (rp_id == item_rp or rp_id.endswith("." + item_rp)):
                continue
            if allow_ids and it["passkey_credential_id"] not in allow_ids:
                continue
            matches.append(_enrich_item(it))
        return web.json_response({"passkeys": matches})

    async def handle_passkey_get(request: web.Request) -> web.Response:
        dek = wall.require_dek(touch=True)
        data = await read_json(request)
        rp_id = str(data.get("rp_id", "")).strip().lower()
        origin = str(data.get("origin", "")).strip()
        challenge = str(data.get("challenge", "")).strip()
        credential_id = str(data.get("credential_id", "")).strip()
        allow_ids = [str(x).strip() for x in (data.get("allow_credentials") or []) if str(x).strip()]

        items = repository.list_items(dek, include_archived=False)
        target = None
        for it in items:
            if it.get("category") != "passkey" or not it.get("passkey_credential_id"):
                continue
            if credential_id and it["passkey_credential_id"] == credential_id:
                target = it
                break
            item_rp = str(it.get("passkey_rp_id", "")).lower()
            if rp_id and (rp_id == item_rp or rp_id.endswith("." + item_rp)):
                if not allow_ids or it["passkey_credential_id"] in allow_ids:
                    target = it
                    break

        if not target:
            return _json_error("No matching passkey found in CasuallyStored.", status=404)

        new_count, assertion = sign_passkey_assertion(item=target, origin=origin, challenge_b64u=challenge)
        repository.update_item(dek, target["id"], {"passkey_sign_count": new_count})
        repository.log_event("passkey_signed", f"Signed WebAuthn assertion for {target['passkey_rp_id']}.")
        return web.json_response({"assertion": assertion, "item": _enrich_item(target)})

    app.router.add_get("/", handle_index)
    app.router.add_get("/api/bootstrap", handle_bootstrap)
    app.router.add_get("/api/status", handle_status)
    app.router.add_post("/api/vault/init", handle_init)
    app.router.add_post("/api/vault/unlock", handle_unlock)
    app.router.add_post("/api/vault/lock", handle_lock)
    app.router.add_post("/api/vault/touch", handle_touch)
    app.router.add_post("/api/vault/rotate-passphrase", handle_rotate_passphrase)
    app.router.add_get("/api/items", handle_list_items)
    app.router.add_post("/api/items", handle_create_item)
    app.router.add_put("/api/items/{id}", handle_update_item)
    app.router.add_delete("/api/items/{id}", handle_delete_item)
    app.router.add_post("/api/generator", handle_generate)
    app.router.add_post("/api/score", handle_score)
    app.router.add_post("/api/totp/preview", handle_totp_preview)
    app.router.add_get("/api/audit", handle_audit)
    app.router.add_post("/api/breach/check", handle_breach_check)
    app.router.add_post("/api/breach/audit", handle_breach_audit)
    app.router.add_get("/api/settings", handle_get_settings)
    app.router.add_post("/api/settings", handle_update_settings)
    app.router.add_get("/api/events", handle_events)
    app.router.add_get("/api/backups", handle_list_backups)
    app.router.add_post("/api/backups/create", handle_create_backup)
    app.router.add_post("/api/backups/restore", handle_restore_backup)
    app.router.add_post("/api/import/csv", handle_import_csv)
    app.router.add_get("/api/extension/match", handle_match_domain)
    app.router.add_post("/api/passkeys/create", handle_passkey_create)
    app.router.add_get("/api/passkeys/find", handle_passkey_list_for_rp)
    app.router.add_post("/api/passkeys/get", handle_passkey_get)
    async def handle_options(_request: web.Request) -> web.Response:
        return web.Response(status=204)

    app.router.add_route("OPTIONS", "/api/{tail:.*}", handle_options)
    async def handle_static(request: web.Request) -> web.StreamResponse:
        rel = request.match_info["path"]
        parts = Path(rel).parts
        if not parts or ".." in parts or any(p.startswith(("/", "\\")) for p in parts):
            return _json_error("Invalid static path.", status=400)
        target = STATIC_DIR.joinpath(*parts)
        if not target.is_file():
            return _json_error("Static asset not found.", status=404)
        return web.FileResponse(target)

    app.router.add_get("/static/{path:.+}", handle_static)

    return app
