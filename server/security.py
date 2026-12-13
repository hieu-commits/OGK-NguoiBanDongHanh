"""Bao mat F5: Argon2id/scrypt, IP rate limit, CSRF, Session 12h, HMAC-SHA256, AES-GCM, chong IDOR."""
from __future__ import annotations

import base64
import collections
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.config import HMAC_SECRET, MASTER_KEY_B64

# Uu tien Argon2id (argon2-cffi hoac passlib); du phong hashlib.scrypt (chuan F5)
try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch
    _argon2 = _Argon2Hasher(time_cost=2, memory_cost=65536, parallelism=2)
except Exception:
    _argon2 = None
    _Argon2Mismatch = Exception


def hash_password(password: str) -> str:
    if len(password) < 10:
        raise ValueError("Mat khau phai co toi thieu 10 ky tu (F5).")
    if _argon2 is not None:
        return "argon2:" + _argon2.hash(password)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt:" + base64.b64encode(salt).decode() + ":" + base64.b64encode(dk).decode()


def verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("argon2:") and _argon2 is not None:
        try:
            return _argon2.verify(stored_hash[7:], password)
        except Exception:
            return False
    if stored_hash.startswith("scrypt:"):
        parts = stored_hash.split(":")
        if len(parts) != 3:
            return False
        salt = base64.b64decode(parts[1])
        expected = base64.b64decode(parts[2])
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk, expected)
    return False


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def generate_enrollment_code() -> str:
    """Sinh ma ghep doi 8 ky tu de doc (bo 0/O/1/I)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


# --- AES-GCM encryption for sensitive fields (F5) ---
def _get_aes_key() -> bytes:
    raw = base64.urlsafe_b64decode(MASTER_KEY_B64.encode("ascii"))
    return raw[:32].ljust(32, b"\x00")


def encrypt_sensitive(plaintext: str) -> str:
    aes = AESGCM(_get_aes_key())
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_sensitive(token_b64: str) -> str:
    raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    aes = AESGCM(_get_aes_key())
    return aes.decrypt(nonce, ct, None).decode("utf-8")


# --- Policy HMAC-SHA256 Signing & Verification (F4) ---
POLICY_SIGNED_FIELDS = (
    "policy_id",
    "child_id",
    "version",
    "weekday_quota_min",
    "weekend_quota_min",
    "entertainment_quota_min",
    "games_quota_min",
    "bonus_minutes_today",
    "paused_today",
    "schedule_matrix",
    "app_rules",
    "web_categories",
    "blocked_domains",
    "allowed_domains",
    "safesearch_enforced",
    "offline_grace_days",
)


POLICY_SIGNED_FIELDS = (
    "policy_id",
    "child_id",
    "version",
    "weekday_quota_min",
    "weekend_quota_min",
    "entertainment_quota_min",
    "games_quota_min",
    "bonus_minutes_today",
    "paused_today",
    "schedule_matrix",
    "app_rules",
    "web_categories",
    "blocked_domains",
    "allowed_domains",
    "safesearch_enforced",
    "offline_grace_days",
)


POLICY_SIGNED_FIELDS = ('policy_id', 'child_id', 'version', 'weekday_quota_min', 'weekend_quota_min', 'entertainment_quota_min', 'games_quota_min', 'bonus_minutes_today', 'paused_today', 'schedule_matrix', 'app_rules', 'web_categories', 'blocked_domains', 'allowed_domains', 'safesearch_enforced', 'offline_grace_days')

def canonical_policy_payload(policy_dict: dict[str, Any]) -> bytes:
    filtered = {k: policy_dict[k] for k in POLICY_SIGNED_FIELDS if k in policy_dict}
    return json.dumps(filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_policy(policy_dict: dict[str, Any], secret: str | None = None) -> str:
    key = (secret or HMAC_SECRET).encode("utf-8")
    return hmac.new(key, canonical_policy_payload(policy_dict), hashlib.sha256).hexdigest()


def verify_policy_signature(policy_dict: dict[str, Any], signature: str, secret: str | None = None) -> bool:
    expected = sign_policy(policy_dict, secret=secret)
    return hmac.compare_digest(expected, signature or "")


# --- NT2 Subject Sanitizer (never store full URLs or full paths) ---
_TWO_PART_TLDS = {"com.vn", "edu.vn", "gov.vn", "org.vn", "net.vn", "co.uk", "ac.uk", "com.au"}


def extract_second_level_domain(raw: str) -> str:
    """Rut gon URL/subdomain ve ten mien cap hai (NT2 / F3)."""
    val = (raw or "").strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or val
    val = val.split("/")[0].split(":")[0].strip(".")
    if not val:
        return "unknown"
    parts = val.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return val


def sanitize_event_subject(event_type: str, raw_subject: str) -> str:
    val = (raw_subject or "").strip()
    if event_type in ("domain_query", "blocked_domain"):
        return extract_second_level_domain(val)[:128]
    # Chi giu ten ung dung/tep thuc thi, loai bo duong dan day du va tham so
    val = re.split(r"[\\/]", val)[-1]
    return val[:128] or "system"


# --- In-memory IP Rate Limiter (F5) ---
class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 120, window_sec: int = 60):
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        dq = self._hits[key]
        cutoff = now - self.window_sec
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.max_requests:
            return False
        dq.append(now)
        return True


login_rate_limiter = SlidingWindowRateLimiter(max_requests=20, window_sec=60)
api_rate_limiter = SlidingWindowRateLimiter(max_requests=240, window_sec=60)
