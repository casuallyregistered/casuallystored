"""Entry point for CasuallyStored local password vault."""

from __future__ import annotations

import argparse
import threading
import time
import webbrowser

from aiohttp import web

from casuallystored.config import load_config
from casuallystored.server import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="CasuallyStored — local encrypted password manager")
    parser.add_argument("--port", type=int, default=None, help="Localhost port (default: 8775)")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    args = parser.parse_args()

    cfg = load_config()
    if args.port:
        cfg = cfg.__class__(**{**cfg.__dict__, "port": args.port})

    url = f"http://{cfg.host}:{cfg.port}"
    print(f"CasuallyStored running locally at {url}")
    print(f"Encrypted vault database: {cfg.db_path}")
    print("Press Ctrl+C to lock and stop.")

    if not args.no_browser:
        def _open() -> None:
            time.sleep(0.7)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    app = create_app(cfg)
    web.run_app(app, host=cfg.host, port=cfg.port, print=None)


if __name__ == "__main__":
    main()
