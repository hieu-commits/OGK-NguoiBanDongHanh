"""Cau hinh OGK-Server. Khoa bi mat doc tu bien moi truong hoac tep .env cuc bo (khong hardcode)."""
from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CERTS_DIR = BASE_DIR / "certs"
DB_PATH = BASE_DIR / "ogk_server.db"
ENV_PATH = BASE_DIR / ".env"


def _load_or_init_env() -> None:
    """Neu chua co .env va chua set bien moi truong, tu sinh khoa ngau nhien cho moi truong lab."""
    existing: dict[str, str] = {}
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            existing[k.strip()] = v.strip()
            os.environ.setdefault(k.strip(), v.strip())

    changed = False
    existing["OGK_HMAC_SECRET"] = os.environ.get("OGK_HMAC_SECRET", existing.get("OGK_HMAC_SECRET", ""))
    if not os.environ.get("OGK_HMAC_SECRET"):
        val = secrets.token_hex(32)
        os.environ["OGK_HMAC_SECRET"] = val
        existing["OGK_HMAC_SECRET"] = val
        changed = True
    existing["OGK_MASTER_KEY"] = os.environ.get("OGK_MASTER_KEY", existing.get("OGK_MASTER_KEY", ""))
    if not os.environ.get("OGK_MASTER_KEY"):
        val = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        os.environ["OGK_MASTER_KEY"] = val
        existing["OGK_MASTER_KEY"] = val
        changed = True

    if changed:
        lines = [
            "# Khoa bi mat sinh tu dong cho phong lab OGK (khong commit len Git)",
            f"OGK_HMAC_SECRET={existing['OGK_HMAC_SECRET']}",
            f"OGK_MASTER_KEY={existing['OGK_MASTER_KEY']}",
        ]
        ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


_load_or_init_env()

DATABASE_URL = os.environ.get("OGK_DATABASE_URL", f"sqlite:///{DB_PATH}")
HMAC_SECRET = os.environ["OGK_HMAC_SECRET"]
MASTER_KEY_B64 = os.environ["OGK_MASTER_KEY"]
SERVER_HOST = os.environ.get("OGK_HOST", "0.0.0.0")
SERVER_PORT = int(os.environ.get("OGK_PORT", "8443"))
USE_HTTPS = os.environ.get("OGK_HTTPS", "1") != "0"

SESSION_TTL_HOURS = 12
DEVICE_ACCESS_TTL_MIN = 15
DEVICE_REFRESH_TTL_DAYS = 30
ENROLL_CODE_TTL_MIN = 10
LOGIN_MAX_FAILURES = 5
LOGIN_LOCKOUT_MIN = 15
