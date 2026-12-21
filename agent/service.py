"""OGK-Agent Core Service (Windows Service LocalSystem + che do Console de demo nhanh).
- Ghim chung chi TLS 1.2+ (Certificate Pinning)
- Xac minh chu ky HMAC-SHA256 cua chinh sach (tu choi chinh sach bi sua doi)
- Heartbeat 60s + Dong bo su kien ngoai tuyen theo lo (idempotency_key)
- WebSocket nhan lenh khan < 5 giay
- Chay kem TimeTracker (F1), AppController (F2), DNSProxy 127.0.0.1:53 (F2), IPC Server (NT1/NT4)
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import datetime
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from agent.app_controller import AppController
from agent.config import (
    create_pinned_ssl_context,
    get_data_dir,
    get_device_fingerprint,
    load_pinned_sha256,
    verify_server_cert_pin,
)
from agent.dns_proxy import LocalDNSProxy
from agent.ipc_server import LocalIPCServer
from agent.local_store import LocalAgentStore
from agent.time_tracker import ScreenTimeTracker, lock_windows_workstation
from shared.constants import AGE_PROFILES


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

def verify_policy_hmac(policy: dict[str, Any], secret: str) -> bool:
    sig = policy.get("hmac_signature", "")
    if not sig or not secret:
        return False
    filtered = {k: policy[k] for k in POLICY_SIGNED_FIELDS if k in policy}
    canon = json.dumps(filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), canon, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


class OGKAgentCore:
    def __init__(
        self,
        server_url: str = "https://127.0.0.1:8443",
        dns_port: int = 53,
        ipc_port: int = 18765,
        strict_tray: bool = False,
        dry_run: bool = False,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.dns_port = dns_port
        self.ipc_port = ipc_port
        self.strict_tray = strict_tray
        self.dry_run = dry_run

        self.data_dir = get_data_dir()
        self.store = LocalAgentStore(self.data_dir)
        self.creds: dict[str, Any] | None = self.store.load_credentials()
        self.policy: dict[str, Any] = self.store.load_policy() or self._fallback_policy()
        self._alerts: collections.deque[dict[str, Any]] = collections.deque(maxlen=50)
        self._stop = threading.Event()
        self._last_online_mono = time.monotonic()

        self.time_tracker = ScreenTimeTracker(self._on_event, self._on_alert, dry_run_lock=dry_run)
        self.app_controller = AppController(self._on_event, self._on_alert, dry_run=dry_run)
        self.dns_proxy = LocalDNSProxy(
            get_policy=lambda: self.policy,
            on_event=self._on_event,
            on_alert=self._on_alert,
            bind_ip="127.0.0.1",
            bind_port=dns_port,
        )
        self.ipc = LocalIPCServer(
            data_dir=self.data_dir,
            get_state=self.get_public_state,
            pop_alerts=self.pop_alerts,
            submit_request=self.submit_child_request,
            port=ipc_port,
        )

    def _fallback_policy(self) -> dict[str, Any]:
        p = dict(AGE_PROFILES["balanced_9_11"])
        p.update({
            "policy_id": 1,
            "version": 0,
            "bonus_minutes_today": 0,
            "paused_today": False,
            "app_rules": [],
            "blocked_domains": [],
            "allowed_domains": [],
            "offline_grace_days": 3,
            "updated_by": "Phụ huynh",
        })
        return p

    def _on_event(self, ev_type: str, subject: str, duration_sec: int) -> None:
        self.store.enqueue_event(ev_type, subject, duration_sec, policy_id=self.policy.get("policy_id", 1))

    def _on_alert(self, kind: str, message: str, meta: dict[str, Any]) -> None:
        self._alerts.append({
            "kind": kind,
            "message": message,
            "meta": meta,
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        })
        print(f"[NT4/Alert:{kind}] {message}")

    def pop_alerts(self) -> list[dict[str, Any]]:
        out = []
        while self._alerts:
            out.append(self._alerts.popleft())
        return out

    def get_public_state(self) -> dict[str, Any]:
        dt = self.time_tracker.trusted_local_now()
        quota_sec = self.time_tracker.get_today_quota_sec(self.policy, dt)
        used = int(self.time_tracker.used_sec_today)
        return {
            "enrolled": self.creds is not None,
            "device_id": self.creds["device_id"] if self.creds else None,
            "server_url": self.server_url,
            "policy_version": self.policy.get("version", 0),
            "used_sec_today": used,
            "quota_sec_today": quota_sec,
            "remaining_sec": max(0, quota_sec - used),
            "paused_today": bool(self.policy.get("paused_today", False)),
            "safesearch_enforced": bool(self.policy.get("safesearch_enforced", True)),
            "dns_port": self.dns_port,
        }

    def _http_client(self):
        import httpx  # type: ignore

        parsed = urlparse(self.server_url)
        verify: Any = True
        if parsed.scheme == "https":
            host = (parsed.hostname or "").lower()
            is_render = host.endswith(".onrender.com")
            pin = None if is_render else load_pinned_sha256()
            ca_path = BASE_DIR / "certs" / "ca.crt"
            if pin:
                ok = verify_server_cert_pin(parsed.hostname or "127.0.0.1", parsed.port or 443, pin, ca_path)
                if not ok:
                    raise RuntimeError("Certificate Pinning FAILED: chung chi server khong khop pin SHA-256!")
                verify = create_pinned_ssl_context(ca_path)
        return httpx.Client(base_url=self.server_url, verify=verify, timeout=10.0)

    def enroll(self, code: str, device_name: str = "PC-Cua-Con") -> dict[str, Any]:
        with self._http_client() as client:
            resp = client.post("/enroll", json={
                "code": code.strip().upper(),
                "device_fingerprint": get_device_fingerprint(),
                "device_name": device_name,
            })
            resp.raise_for_status()
            data = resp.json()
            self.creds = data
            self.store.save_credentials(data)
            print(f"[Enroll OK] Da ghep doi thiet bi: device_id={data['device_id']}")
            self.sync_policy()
            return data

    def _auth_headers(self) -> dict[str, str]:
        if not self.creds:
            return {}
        return {"Authorization": f"Bearer {self.creds['access_token']}"}

    def refresh_access_token(self) -> bool:
        if not self.creds:
            return False
        try:
            with self._http_client() as client:
                r = client.post("/enroll/refresh", json={
                    "device_id": self.creds["device_id"],
                    "refresh_token": self.creds["refresh_token"],
                })
                if r.status_code == 200:
                    self.creds["access_token"] = r.json()["access_token"]
                    self.store.save_credentials(self.creds)
                    return True
        except Exception as e:
            print(f"[Auth] Loi refresh token: {e}")
        return False

    def sync_policy(self) -> bool:
        if not self.creds:
            return False
        try:
            with self._http_client() as client:
                r = client.get("/policy", headers=self._auth_headers())
                if r.status_code == 401 and self.refresh_access_token():
                    r = client.get("/policy", headers=self._auth_headers())
                if r.status_code != 200:
                    return False
                pol = r.json()
                secret = self.creds.get("policy_hmac_secret", "")
                if secret and not verify_policy_hmac(pol, secret):
                    print("[SECURITY] TU CHOI CHINH SACH: Chu ky HMAC-SHA256 khong hop le!")
                    return False
                self.policy = pol
                self.store.save_policy(pol)
                print(f"[Policy] Da cap nhat va xac minh HMAC cho policy v{pol.get('version')}")
                return True
        except Exception as e:
            print(f"[Policy] Che do ngoai tuyen (dung ban dem): {e}")
            return False

    def send_heartbeat_and_flush_events(self) -> None:
        if not self.creds:
            return
        try:
            with self._http_client() as client:
                r = client.post("/agent/heartbeat", headers=self._auth_headers(), json={
                    "policy_version": int(self.policy.get("version", 0)),
                    "used_sec_today": int(self.time_tracker.used_sec_today),
                    "entertainment_sec_today": int(self.time_tracker.entertainment_sec_today),
                    "games_sec_today": int(self.time_tracker.games_sec_today),
                    "status": "online",
                })
                if r.status_code == 401 and self.refresh_access_token():
                    r = client.post("/agent/heartbeat", headers=self._auth_headers(), json={
                        "policy_version": int(self.policy.get("version", 0)),
                        "used_sec_today": int(self.time_tracker.used_sec_today),
                        "status": "online",
                    })
                if r.status_code == 200:
                    self._last_online_mono = time.monotonic()
                    hb = r.json()
                    if hb.get("server_utc"):
                        self.time_tracker.sync_server_time(hb["server_utc"])
                    if hb.get("need_policy_sync"):
                        self.sync_policy()
                    for cmd in hb.get("commands", []):
                        self.handle_remote_command(cmd)

                # Dong bo hang doi su kien ngoai tuyen theo lo
                queued = self.store.peek_events(limit=100)
                if queued:
                    payload = {
                        "events": [
                            {k: v for k, v in ev.items() if k != "id"}
                            for ev in queued
                        ]
                    }
                    er = client.post("/events", headers=self._auth_headers(), json=payload)
                    if er.status_code == 200:
                        self.store.delete_events([ev["id"] for ev in queued])
        except Exception as e:
            print(f"[Heartbeat] Ngoai tuyen, tiep tuc chay tu cache cuc bo: {e}")

    def submit_child_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.creds:
            return {"ok": False, "detail": "Agent chưa ghép đôi với OGK-Server."}
        try:
            with self._http_client() as client:
                r = client.post("/agent/requests", headers=self._auth_headers(), json=payload)
                if r.status_code == 401 and self.refresh_access_token():
                    r = client.post("/agent/requests", headers=self._auth_headers(), json=payload)
                return r.json()
        except Exception as e:
            return {"ok": False, "detail": str(e)}


    # --- OGK_ACK_IDEMPOTENCY_PATCH ---
    def _agent_db_path(self) -> str | None:
        store = getattr(self, "store", None)
        for attr in ("db_path", "path", "sqlite_path"):
            val = getattr(store, attr, None)
            if val:
                return str(val)
        return None

    def _post_command_ack(self, command_id: int, version: int | None = None, note: str = "applied") -> None:
        if not self.creds:
            return
        try:
            with self._http_client() as client:
                body = {
                    "device_id": self.creds.get("device_id"),
                    "applied_version": version,
                    "result_note": note,
                }
                r = client.post(f"/commands/{int(command_id)}/ack", headers=self._auth_headers(), json=body)
                if r.status_code == 401 and self.refresh_access_token():
                    r = client.post(f"/commands/{int(command_id)}/ack", headers=self._auth_headers(), json=body)
        except Exception as e:
            print(f"[ACK] Loi gui HTTP ACK cho command_id={command_id}: {e}")

    def _should_skip_rollback_policy(self, msg: dict) -> bool:
        payload = msg.get("payload") or {}
        incoming_ver = payload.get("policy_version") if "policy_version" in payload else msg.get("policy_version")
        if incoming_ver is None:
            return False
        try:
            inc = int(incoming_ver)
            cur = int((self.policy or {}).get("version", 0))
            if inc < cur:
                print(f"[Policy] Tu choi rollback policy_version={inc} < hien tai={cur}")
                return True
        except Exception:
            pass
        return False

    def handle_remote_command(self, msg: dict[str, Any]) -> None:
        cmd = msg.get("command")
        payload = msg.get("payload") or {}
        raw_cmd_id = msg.get("command_id") if msg.get("command_id") is not None else payload.get("command_id")
        cmd_id = None
        if raw_cmd_id is not None:
            try:
                cmd_id = int(raw_cmd_id)
            except Exception:
                cmd_id = None
        db_path = self._agent_db_path()
        if cmd_id is not None and db_path:
            try:
                from agent.local_store import is_command_applied
                if is_command_applied(db_path, cmd_id):
                    print(f"[Command] Bo qua lenh trung (da ap dung): command_id={cmd_id}")
                    self._post_command_ack(cmd_id, version=payload.get("policy_version"), note="duplicate_skipped")
                    return
            except Exception as e:
                print(f"[Command] Loi kiem tra applied_commands: {e}")
        if cmd == "policy_updated" and self._should_skip_rollback_policy(msg):
            if cmd_id is not None:
                self._post_command_ack(cmd_id, version=payload.get("policy_version"), note="rollback_rejected")
            return
        print(f"[Command] Nhan lenh khan: {cmd} {payload}")
        if cmd == "policy_updated":
            self.sync_policy()
        elif cmd == "lock_now":
            self._on_alert("locked", "Phụ huynh vừa gửi lệnh khóa màn hình công khai.", payload)
            self._on_event("locked", "remote_lock_now", 0)
            lock_windows_workstation(self.dry_run)
        elif cmd == "add_time":
            mins = int(payload.get("minutes", 15))
            self._on_alert("override_granted", f"Phụ huynh vừa cộng thêm {mins} phút cho con!", payload)
            self.sync_policy()
        elif cmd == "break_15m":
            self.time_tracker.grant_break(int(payload.get("minutes", 15)))
        elif cmd == "pause_today":
            self._on_alert("override_granted", "Phụ huynh vừa thay đổi chế độ tạm dừng giới hạn hôm nay.", payload)
            self.sync_policy()
        elif cmd == "wipe_data":
            self.store.wipe_activity_data()
            self.time_tracker.used_sec_today = 0
            self._on_alert("wipe_data", "Toàn bộ dữ liệu hoạt động cục bộ đã được xóa theo yêu cầu phụ huynh.", {})
        elif cmd == "revoked":
            self._on_alert("revoked", "Thiết bị đã được phụ huynh gỡ kết nối.", {})
            self.stop()
        if cmd_id is not None:
            ver = payload.get("policy_version")
            if db_path:
                try:
                    from agent.local_store import mark_command_applied
                    mark_command_applied(db_path, cmd_id, int(ver) if ver is not None else None)
                except Exception as e:
                    print(f"[Command] Loi ghi applied_commands: {e}")
            self._post_command_ack(cmd_id, version=ver, note=f"applied:{cmd}")

    async def _ws_loop(self) -> None:
        try:
            import websockets  # type: ignore
        except ImportError:
            print("[WS] Chua cai thu vien websockets; dung fallback heartbeat 60s.")
            return

        parsed = urlparse(self.server_url)
        ws_scheme = "wss" if parsed.scheme == "https" else "ws"
        ssl_ctx = create_pinned_ssl_context() if ws_scheme == "wss" else None

        while not self._stop.is_set():
            if not self.creds:
                await asyncio.sleep(5)
                continue
            ws_url = f"{ws_scheme}://{parsed.netloc}/ws/agent/{self.creds['device_id']}?token={self.creds['access_token']}"
            try:
                async with websockets.connect(ws_url, ssl=ssl_ctx, ping_interval=20, ping_timeout=20) as ws:
                 print("[WS] Da ket noi WebSocket nhan lenh khan (< 5 giay)!")
                 while not self._stop.is_set():
                     try:
                         raw = await asyncio.wait_for(ws.recv(), timeout=30.0)
                     except asyncio.TimeoutError:
                         continue
                     msg = json.loads(raw)
                     self.handle_remote_command(msg)
                     if msg.get("command_id"):
                         await ws.send(json.dumps({"type": "ack", "command_id": msg["command_id"]}))
            except Exception as e:
                print(f"[WS] Mat ket noi WebSocket ({e}), thu lai sau 5s...")
                self.refresh_access_token()
                await asyncio.sleep(5)

    def start(self) -> None:
        print("[OGK-Agent] Khoi dong cong khai (NT1)...")
        self.ipc.start()
        self.dns_proxy.start()
        self._on_alert("startup", "Người Bạn Đồng Hành đã khởi động công khai để hỗ trợ con.", {})

        # Thread WebSocket
        threading.Thread(target=lambda: asyncio.run(self._ws_loop()), daemon=True).start()

        # Vong lap chinh (tick 2s, heartbeat 60s)
        last_hb = 0.0
        while not self._stop.is_set():
            now_m = time.monotonic()
            offline_days = (now_m - self._last_online_mono) / 86400.0
            self.time_tracker.tick(self.policy, offline_days=offline_days)
            self.app_controller.scan_and_enforce(self.policy)

            # F5 Chong lam dung: neu che do strict_tray bat ma Tray UI bien mat > 45s -> tu dung!
            if self.strict_tray and (now_m - self.ipc.last_tray_ping_mono) > 45.0:
                print("[F5 Anti-Abuse] Khong phat hien bieu tuong Tray UI cong khai -> OGK-Agent tu dung!")
                self.stop()
                break

            if (now_m - last_hb) >= 60.0:
                self.send_heartbeat_and_flush_events()
                last_hb = now_m
            time.sleep(2.0)

    def stop(self) -> None:
        self._stop.set()
        self.dns_proxy.stop()
        self.ipc.stop()


# --- Windows Service Wrapper (pywin32 - LocalSystem) ---
try:
    import servicemanager  # type: ignore
    import win32event  # type: ignore
    import win32service  # type: ignore
    import win32serviceutil  # type: ignore

    class OGKWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "OGK Nguoi Ban Dong Hanh Agent"
        _svc_description_ = "Dich vu ho tro quan ly thoi gian va loc DNS an toan, minh bach cho tre em (NT1-NT6)."

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.core = OGKAgentCore(
                server_url=os.environ.get("OGK_SERVER_URL", "https://127.0.0.1:8443"),
                dns_port=int(os.environ.get("OGK_DNS_PORT", "53")),
            )

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.core.stop()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):
            os.environ["OGK_SERVICE_MODE"] = "1"
            servicemanager.LogInfoMsg("OGKAgentService dang khoi dong cong khai.")
            self.core.start()
except ImportError:
    OGKWindowsService = None  # type: ignore


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK-Agent (Windows Service / Console Mode)")
    parser.add_argument("--console", action="store_true", help="Chay che do console de test nhanh")
    parser.add_argument("--enroll", type=str, help="Ma ghep doi 8 ky tu tu App Phu huynh")
    parser.add_argument("--device-name", default=os.environ.get("COMPUTERNAME", "PC-Cua-Con"))
    parser.add_argument("--server", default=os.environ.get("OGK_SERVER_URL", "https://127.0.0.1:8443"))
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--strict-tray", action="store_true", help="Bat F5: tu dung neu Tray UI khong hien thi")
    parser.add_argument("--dry-run", action="store_true", help="Khong khoa man hinh/kill process that khi debug")
    args, remaining = parser.parse_known_args()

    if args.enroll:
        core = OGKAgentCore(server_url=args.server, dns_port=args.dns_port, dry_run=args.dry_run)
        core.enroll(args.enroll, device_name=args.device_name)
        if not args.console:
            return

    if args.console or OGKWindowsService is None:
        core = OGKAgentCore(
            server_url=args.server,
            dns_port=args.dns_port,
            strict_tray=args.strict_tray,
            dry_run=args.dry_run,
        )
        try:
            core.start()
        except KeyboardInterrupt:
            core.stop()
    else:
        win32serviceutil.HandleCommandLine(OGKWindowsService)


if __name__ == "__main__":
    main()
