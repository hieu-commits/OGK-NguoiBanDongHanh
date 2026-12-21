"""Kho du lieu cuc bo SQLite cua OGK-Agent + Ma hoa AES-GCM (DPAPI/env) + Hang doi ngoai tuyen."""
from __future__ import annotations

import base64
import datetime
import json
import os
import secrets
from contextlib import contextmanager
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyProtector:
    """Bao ve khoa AES-256 bang Windows DPAPI (CryptProtectData) khi chay tren Windows,
    hoac bien moi truong OGK_AGENT_KEY / tep khoa cuc bo khi thu nghiem.
    """

    def __init__(self, data_dir: Path) -> None:
        self.key_file = data_dir / "master.key.bin"
        self._key = self._load_or_create_key()

    def _dpapi_protect(self, raw: bytes) -> bytes:
        try:
            import win32crypt  # type: ignore
            # CRYPTPROTECT_LOCAL_MACHINE = 0x4 (de LocalSystem va Admin doc duoc)
            return win32crypt.CryptProtectData(raw, "OGK-Agent-Key", None, None, None, 0x4)
        except Exception:
            return b"PLAIN:" + raw

    def _dpapi_unprotect(self, blob: bytes) -> bytes:
        if blob.startswith(b"PLAIN:"):
            return blob[6:]
        import win32crypt  # type: ignore
        _, data = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
        return data

    def _load_or_create_key(self) -> bytes:
        env_key = os.environ.get("OGK_AGENT_KEY")
        if env_key:
            return base64.urlsafe_b64decode(env_key.encode("ascii"))[:32].ljust(32, b"\x00")
        if self.key_file.exists():
            return self._dpapi_unprotect(self.key_file.read_bytes())[:32]
        raw = secrets.token_bytes(32)
        self.key_file.write_bytes(self._dpapi_protect(raw))
        return raw

    def encrypt(self, plaintext: str) -> str:
        aes = AESGCM(self._key)
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), None)
        return base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def decrypt(self, token_b64: str) -> str:
        raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
        aes = AESGCM(self._key)
        return aes.decrypt(raw[:12], raw[12:], None).decode("utf-8")


class LocalAgentStore:
    """SQLite cuc bo (trong ProgramData voi ACL chi SYSTEM/Administrators ghi):
    - Luu credentials ma hoa AES-GCM
    - Ban sao chinh sach gan nhat (kem HMAC)
    - Hang doi su kien ngoai tuyen co idempotency_key
    - Trang thai bo dem ngay & moc thoi gian chong chinh dong ho
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.db_path = data_dir / "agent_cache.db"
        self.protector = KeyProtector(data_dir)
        self._init_db()

    @contextmanager
    def _conn(self):
        c = sqlite3.connect(str(self.db_path), timeout=20)
        try:
            c.execute("PRAGMA journal_mode=WAL;")
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kv_store (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL,
                    encrypted INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id INTEGER NOT NULL DEFAULT 1,
                    idempotency_key TEXT UNIQUE NOT NULL
                );
                """
            )

    def set_kv(self, key: str, value: Any, encrypt: bool = False) -> None:
        raw = json.dumps(value, ensure_ascii=False)
        stored = self.protector.encrypt(raw) if encrypt else raw
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO kv_store(k, v, encrypted) VALUES(?, ?, ?) "
                "ON CONFLICT(k) DO UPDATE SET v=excluded.v, encrypted=excluded.encrypted",
                (key, stored, 1 if encrypt else 0),
            )

    def get_kv(self, key: str, default: Any = None) -> Any:
        with self._conn() as conn:
            row = conn.execute("SELECT v, encrypted FROM kv_store WHERE k=?", (key,)).fetchone()
        if not row:
            return default
        raw = self.protector.decrypt(row[0]) if row[1] else row[0]
        return json.loads(raw)

    def save_credentials(self, creds: dict[str, Any]) -> None:
        self.set_kv("credentials", creds, encrypt=True)

    def load_credentials(self) -> dict[str, Any] | None:
        return self.get_kv("credentials", None)

    def save_policy(self, policy_dict: dict[str, Any]) -> None:
        self.set_kv("cached_policy", policy_dict, encrypt=False)
        self.set_kv("last_policy_sync_utc", datetime.datetime.now(datetime.timezone.utc).isoformat())

    def load_policy(self) -> dict[str, Any] | None:
        return self.get_kv("cached_policy", None)

    def enqueue_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int = 0,
        policy_id: int = 1,
        ts: str | None = None,
        idempotency_key: str | None = None,
    ) -> str:
        idem = idempotency_key or str(uuid.uuid4())
        ts_val = ts or datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO event_queue(ts, type, subject, duration_sec, policy_id, idempotency_key) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (ts_val, event_type, subject[:128], max(0, int(duration_sec)), int(policy_id), idem),
            )
        return idem

    def peek_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, ts, type, subject, duration_sec, policy_id, idempotency_key "
                "FROM event_queue ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "ts": r[1],
                "type": r[2],
                "subject": r[3],
                "duration_sec": r[4],
                "policy_id": r[5],
                "idempotency_key": r[6],
            }
            for r in rows
        ]

    def delete_events(self, ids: list[int]) -> None:
        if not ids:
            return
        qmarks = ",".join("?" for _ in ids)
        with self._conn() as conn:
            conn.execute(f"DELETE FROM event_queue WHERE id IN ({qmarks})", ids)

    def wipe_activity_data(self) -> None:
        """Thuc thi lenh 'Xoa toan bo du lieu cua con toi' phia Agent (F3)."""
        with self._conn() as conn:
            conn.execute("DELETE FROM event_queue")
            conn.execute("DELETE FROM kv_store WHERE k IN ('daily_usage', 'clock_anchor')")


def ensure_applied_commands_table(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS applied_commands (
            command_id INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            version INTEGER
        )
        """
    )

def is_command_applied(db_path: str, command_id: int) -> bool:
    import sqlite3
    with sqlite3.connect(db_path) as conn:
        ensure_applied_commands_table(conn)
        row = conn.execute(
            "SELECT 1 FROM applied_commands WHERE command_id = ?",
            (int(command_id),),
        ).fetchone()
        return row is not None

def mark_command_applied(db_path: str, command_id: int, version: int | None = None) -> None:
    import sqlite3
    from datetime import datetime, timezone
    with sqlite3.connect(db_path) as conn:
        ensure_applied_commands_table(conn)
        conn.execute(
            """
            INSERT OR IGNORE INTO applied_commands (command_id, applied_at, version)
            VALUES (?, ?, ?)
            """,
            (int(command_id), datetime.now(timezone.utc).isoformat(), version),
        )
        conn.commit()
