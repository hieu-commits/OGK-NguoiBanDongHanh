"""May chu IPC cuc bo 127.0.0.1:18765 co token cuc bo cho giao tiep Service <-> Tray UI.
Thuc thi nguyen tac chong an (F5): theo doi nhip tim cua Tray UI de dam bao bieu tuong luon hien thi.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


class LocalIPCServer:
    def __init__(
        self,
        data_dir: Path,
        get_state: Callable[[], dict[str, Any]],
        pop_alerts: Callable[[], list[dict[str, Any]]],
        submit_request: Callable[[dict[str, Any]], dict[str, Any]],
        port: int = 18765,
    ) -> None:
        self.token = secrets.token_hex(24)
        self.token_path = data_dir / "ipc_token.txt"
        self.token_path.write_text(self.token, encoding="utf-8")

        self.get_state = get_state
        self.pop_alerts = pop_alerts
        self.submit_request = submit_request
        self.port = port
        self.last_tray_ping_mono: float = time.monotonic()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        ipc = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _check_auth(self) -> bool:
                if self.headers.get("X-OGK-Local-Token") != ipc.token:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b'{"detail":"Invalid IPC token"}')
                    return False
                return True

            def _send_json(self, code: int, data: dict[str, Any]) -> None:
                body = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if not self._check_auth():
                    return
                if self.path == "/ipc/status":
                    ipc.last_tray_ping_mono = time.monotonic()
                    self._send_json(200, {
                        "state": ipc.get_state(),
                        "alerts": ipc.pop_alerts(),
                    })
                else:
                    self._send_json(404, {"detail": "Not found"})

            def do_POST(self):
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                if self.path == "/ipc/request":
                    ipc.last_tray_ping_mono = time.monotonic()
                    res = ipc.submit_request(payload)
                    self._send_json(200, res)
                else:
                    self._send_json(404, {"detail": "Not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        print(f"[IPC] Local IPC lang nghe tai http://127.0.0.1:{self.port} (token: {self.token_path})")

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
