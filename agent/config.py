"""Cau hinh OGK-Agent, duong dan ProgramData va Certificate Pinning (TLS 1.2+)."""
from __future__ import annotations

import hashlib
import os
import platform
import socket
import ssl
import uuid
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    r"""Dung C:\ProgramData\OGK tren Windows khi chay dich vu; hoac ./agent_data khi chay demo cuc bo."""
    env_dir = os.environ.get("OGK_AGENT_DATA_DIR")
    if env_dir:
        p = Path(env_dir)
    elif os.name == "nt" and os.environ.get("OGK_SERVICE_MODE") == "1":
        p = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "OGK"
    else:
        p = BASE_DIR / "agent_data"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_device_fingerprint() -> str:
    raw = f"{platform.node()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load_pinned_sha256(pin_file: Path | None = None) -> str | None:
    p = pin_file or (BASE_DIR / "certs" / "server_pin.sha256")
    if p.exists():
        return p.read_text(encoding="utf-8").strip().lower()
    return os.environ.get("OGK_SERVER_CERT_PIN", "").strip().lower() or None


def create_pinned_ssl_context(ca_cert_path: Path | None = None) -> ssl.SSLContext:
    """Tao SSLContext TLS 1.2+ xac minh chung chi CA phong lab."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca_path = ca_cert_path or (BASE_DIR / "certs" / "ca.crt")
    if ca_path.exists():
        ctx.load_verify_locations(cafile=str(ca_path))
    return ctx


def verify_server_cert_pin(host: str, port: int, expected_pin_sha256: str, ca_cert_path: Path | None = None) -> bool:
    """Ghim chung chi (Certificate Pinning - F5): tu choi ket noi neu SHA-256 chung chi server khong khop."""
    ctx = create_pinned_ssl_context(ca_cert_path)
    with socket.create_connection((host, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            actual = hashlib.sha256(der).hexdigest().lower()
            return actual == expected_pin_sha256.lower()
