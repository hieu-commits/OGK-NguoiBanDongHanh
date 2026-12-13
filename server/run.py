"""Khoi chay OGK-Server voi TLS 1.2+ (mac dinh) hoac HTTP cho test nhanh."""
from __future__ import annotations

import argparse
import os
import ssl
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OGK-Server")
    parser.add_argument("--host", default=os.environ.get("OGK_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("OGK_PORT", "8443")))
    parser.add_argument("--http", action="store_true", help="Chay HTTP khong TLS (chi dung khi debug)")
    args = parser.parse_args()

    if args.http:
        os.environ["OGK_HTTPS"] = "0"
    else:
        os.environ["OGK_HTTPS"] = "1"
        certs_dir = BASE_DIR / "certs"
        if not (certs_dir / "server.crt").exists() or not (certs_dir / "server.key").exists():
            print("[INFO] Chua co chung chi TLS lab, dang tu dong tao...")
            subprocess.run([sys.executable, str(BASE_DIR / "scripts" / "generate_certs.py")], check=True)

    import uvicorn

    if args.http:
        print(f"[OGK-Server] Dang chay HTTP tai http://127.0.0.1:{args.port}")
        uvicorn.run("server.main:app", host=args.host, port=args.port, reload=False)
    else:
        certs_dir = BASE_DIR / "certs"
        print(f"[OGK-Server] Dang chay HTTPS (TLS 1.2+) tai https://127.0.0.1:{args.port}")
        print("             (Trinh duyet se bao canh bao CA tu ky -> chon Advanced -> Proceed)")
        uvicorn.run(
            "server.main:app",
            host=args.host,
            port=args.port,
            ssl_keyfile=str(certs_dir / "server.key"),
            ssl_certfile=str(certs_dir / "server.crt"),
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
            reload=False,
        )


if __name__ == "__main__":
    main()
