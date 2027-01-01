![CasuallyStored — Self-hosted password manager & Guard Wall](docs/assets/brand/project-banner.png)

Local-first encrypted password vault and Guard Wall studio for **Casual User** (`@casuallyregistered`).

## Showcase & Publishing

- **GitHub Pages site:** `docs/` (configure GitHub Pages to deploy from `branch: main`, folder `/docs`).
- **Published assets:** `docs/assets/brand/` and `docs/assets/mascots/` (self-contained, clean relative paths).
- **Excluded from publish:** `extension/`, local `data/`, `backups/`, and `*.cstore` files are intentionally not part of `docs/`.

## Getting started

```powershell
pip install -r requirements.txt
python main.py
```

Or double-click **`run-casuallystored.bat`** on Windows. The vault studio opens at `http://127.0.0.1:8775`.

## Security & Technique

- **Envelope encryption** · Random 256-bit Data Encryption Key (DEK) wrapped by a salted **scrypt** Key Encryption Key (`N=32768, r=8, p=1`).
- **AES-256-GCM at rest** · Every entry's title, username, password, URL, TOTP secret, card details, and notes are encrypted individually with a unique 96-bit nonce and item-bound AAD.
- **Guard Wall** · Locked at rest, automatic inactivity lock, failed-unlock exponential backoff, memory key zeroing on lock, per-session CSRF token, `Cache-Control: no-store`, and strict `127.0.0.1` binding.
- **Local Audit & TOTP** · Built-in RFC 6238 2FA authenticator with 30s countdown rings, password/passphrase generator with entropy scoring, and in-memory Guard Wall health scanner (weak, reused, stale, HTTP, missing 2FA).
- **Automated Tests** · Run `pytest -v` to verify cryptography, tamper detection, TOTP RFC vectors, Guard Wall lockout, CSRF, CSV import, and encrypted `.cstore` backups.
