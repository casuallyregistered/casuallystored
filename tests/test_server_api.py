"""End-to-end aiohttp API tests: CSRF enforcement, Guard Wall 423 lockout, CRUD & audit."""

from __future__ import annotations

import asyncio
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from casuallystored.config import AppConfig
from casuallystored.crypto import KdfParams
from casuallystored.guard_wall import GuardWallManager
from casuallystored.server import create_app
from casuallystored.vault import VaultRepository

FAST_KDF = KdfParams(n=2**12, r=8, p=1)


def _run(coro):
    return asyncio.run(coro)


def test_full_api_lifecycle_and_csrf_protection(tmp_path: Path) -> None:
    async def scenario() -> None:
        cfg = AppConfig(
            root_dir=tmp_path,
            data_dir=tmp_path / "data",
            backups_dir=tmp_path / "backups",
            db_path=tmp_path / "data" / "test.db",
        )
        repo = VaultRepository(cfg.db_path)
        wall = GuardWallManager(repo, kdf_params=FAST_KDF)
        app = create_app(cfg, repo=repo, guard_wall=wall)

        async with TestClient(TestServer(app)) as client:
            # 1. Bootstrap exposes CSRF token and locked/uninitialized status
            r = await client.get("/api/bootstrap")
            assert r.status == 200
            assert "no-store" in r.headers.get("Cache-Control", "")
            boot = await r.json()
            csrf = boot["csrf_token"]
            assert boot["guard_wall"]["initialized"] is False
            headers = {"X-CasuallyStored-CSRF": csrf}

            # 2. Missing CSRF must be rejected with 403
            r_no_csrf = await client.post("/api/vault/init", json={"passphrase": "VaultMaster!2027"})
            assert r_no_csrf.status == 403

            # 3. Accessing items while locked returns 423 Locked
            r_locked = await client.get("/api/items")
            assert r_locked.status == 423

            # 4. Initialize vault
            r_init = await client.post("/api/vault/init", headers=headers, json={"passphrase": "VaultMaster!2027"})
            assert r_init.status == 201

            # 5. Create, list, update, audit, and delete an item
            r_create = await client.post(
                "/api/items",
                headers=headers,
                json={
                    "title": "Benchmate GitHub",
                    "category": "login",
                    "username": "casuallyregistered",
                    "password": "StrongPassword!8899#Xy",
                    "url": "https://github.com/casuallyregistered/benchmate",
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                },
            )
            assert r_create.status == 201
            created = (await r_create.json())["item"]
            assert created["totp"] is not None and len(created["totp"]["code"]) == 6

            r_list = await client.get("/api/items")
            assert r_list.status == 200
            assert len((await r_list.json())["items"]) == 1

            r_audit = await client.get("/api/audit")
            assert r_audit.status == 200
            audit = await r_audit.json()
            assert audit["score"] == 100

            # 6. Lock vault -> /api/items returns 423 again
            r_lock = await client.post("/api/vault/lock", headers=headers)
            assert r_lock.status == 200
            assert (await client.get("/api/items")).status == 423

            # 7. Unlock with valid passphrase -> delete works
            assert (await client.post("/api/vault/unlock", headers=headers, json={"passphrase": "VaultMaster!2027"})).status == 200
            assert (await client.delete(f"/api/items/{created['id']}", headers=headers)).status == 200
            assert len((await (await client.get("/api/items")).json())["items"]) == 0

            # 8. Static index page serves cleanly
            r_home = await client.get("/")
            assert r_home.status == 200
            html = await r_home.text()
            assert "CasuallyStored" in html

    _run(scenario())
