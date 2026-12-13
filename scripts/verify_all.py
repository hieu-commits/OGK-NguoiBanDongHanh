"""Bo kiem thu tu dong cac tieu chi nghiem thu F1-F5 va Phu luc 50+ ten mien."""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.app_controller import AppController, compute_file_sha256
from agent.dns_proxy import DomainPolicyEngine, LocalDNSProxy, build_safesearch_response, encode_dns_name, parse_dns_question
from agent.local_store import LocalAgentStore
from agent.service import verify_policy_hmac
from agent.time_tracker import ScreenTimeTracker
from server.security import (
    decrypt_sensitive,
    encrypt_sensitive,
    extract_second_level_domain,
    hash_password,
    sign_policy,
    verify_password,
)
from shared.constants import AGE_PROFILES, DOH_ENDPOINTS, PERMANENT_SAFETY_ALLOWLIST


def make_dns_query(domain: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + q


def run_tests() -> None:
    print("=== [1/6] Kiem thu F5: Mat khau >=10 ky tu, AES-GCM, HMAC chinh sach, NT2 URL Strip ===")
    try:
        hash_password("short123")
        raise AssertionError("Phai tu choi mat khau < 10 ky tu!")
    except ValueError:
        pass
    pw_hash = hash_password("PhuHuynh@2026!")
    assert verify_password("PhuHuynh@2026!", pw_hash)
    assert not verify_password("WrongPass@2026!", pw_hash)

    ct = encrypt_sensitive("secret-totp-seed-1234")
    assert decrypt_sensitive(ct) == "secret-totp-seed-1234"

    pol = {"policy_id": 1, "version": 2, "weekday_quota_min": 120}
    pol["hmac_signature"] = sign_policy(pol, secret="lab-hmac-secret")
    assert verify_policy_hmac(pol, "lab-hmac-secret")
    pol_tampered = dict(pol, weekday_quota_min=999)
    assert not verify_policy_hmac(pol_tampered, "lab-hmac-secret"), "Phai tu choi chinh sach bi sua doi!"

    assert extract_second_level_domain("https://sub.khoahoc.olm.vn/bai-tap/123?token=abc") == "olm.vn"
    assert extract_second_level_domain("https://www.khanacademy.org/math/algebra") == "khanacademy.org"
    print("  [PASS] F5 Security + NT2 sanitization OK.")

    print("=== [2/6] Kiem thu F1: Han muc 3 phut, an han 60s, chong lui dong ho 3 gio ===")
    events = []
    alerts = []
    tracker = ScreenTimeTracker(
        on_event=lambda t, s, d: events.append((t, s, d)),
        on_alert=lambda k, m, meta: alerts.append((k, m, meta)),
        dry_run_lock=True,
    )
    pol_3m = {
        "weekday_quota_min": 3,
        "weekend_quota_min": 3,
        "bonus_minutes_today": 0,
        "paused_today": False,
        "schedule_matrix": ["1" * 48 for _ in range(7)],
        "offline_grace_days": 3,
    }
    t0_m, t0_w = 1000.0, 1763640000.0
    tracker._last_mono = t0_m
    tracker._last_wall = t0_w
    # Dung 120 giay (con 1 phut -> canh bao)
    res1 = tracker.tick(pol_3m, now_mono=t0_m + 120, now_wall=t0_w + 120, idle_sec=0, screen_locked=False)
    assert res1["used_sec_today"] == 120
    # Lui dong ho he thong 3 gio (-10800s) trong khi monotonic tang them 30s
    res_tamper = tracker.tick(pol_3m, now_mono=t0_m + 150, now_wall=t0_w + 150 - 10800, idle_sec=0, screen_locked=False)
    assert res_tamper["tampered"] is True
    assert res_tamper["used_sec_today"] == 150, "Quota khong duoc giam/tang khi lui dong ho!"
    assert any("clock_tamper_detected" in e[1] for e in events)
    # Khi idle > 5 phut -> KHONG cong them thoi gian
    res_idle = tracker.tick(pol_3m, now_mono=t0_m + 210, now_wall=t0_w + 210 - 10800, idle_sec=360, screen_locked=False)
    assert res_idle["used_sec_today"] == 150, "Khong tinh gio khi idle > 5 phut!"
    # Dung not 35s -> vuot 3 phut (185s) -> vao an han 60s
    res_grace = tracker.tick(pol_3m, now_mono=t0_m + 245, now_wall=t0_w + 245 - 10800, idle_sec=0, screen_locked=False)
    assert res_grace["action"] == "grace_period"
    # Sau 65s an han -> khoa may
    res_lock = tracker.tick(pol_3m, now_mono=t0_m + 310, now_wall=t0_w + 310 - 10800, idle_sec=0, screen_locked=False)
    assert res_lock["action"] == "lock_quota_exceeded"
    print("  [PASS] F1 Quota 3m + Idle + Clock rollback (-3h) + Grace 60s + Lock OK.")

    print("=== [3/6] Kiem thu F2: Chan ung dung qua SHA-256 (doi ten notepad.exe -> game.exe) ===")
    with tempfile.TemporaryDirectory() as td:
        orig = Path(td) / "notepad.exe"
        renamed = Path(td) / "game.exe"
        orig.write_bytes(b"MZ-DEMO-NOTEPAD-BINARY-CONTENT-2026")
        sha = compute_file_sha256(str(orig))
        shutil.copyfile(orig, renamed)

        ctrl = AppController(lambda *a: None, lambda *a: None, dry_run=True)
        rules = [{"name": "Notepad Demo", "exe_name": "notepad.exe", "sha256": sha, "allowed": False}]
        matched_rule, match_by = ctrl.match_blocked_rule("game.exe", str(renamed), rules)
        assert matched_rule is not None and match_by == "sha256", "Phai nhan dien dung game.exe qua SHA-256!"
    print("  [PASS] F2 SHA-256 rename detection (notepad.exe -> game.exe) OK.")

    print("=== [4/6] Kiem thu F2: Bo 250 ten mien & Bo 50+ ten mien Phu luc (DNS Proxy) ===")
    engine = DomainPolicyEngine(ROOT / "data" / "domain_categories.json")
    assert len(engine.domain_to_category) >= 200, f"Can >=200 ten mien, hien co {len(engine.domain_to_category)}"

    policy_6_11 = dict(AGE_PROFILES["balanced_9_11"])
    policy_6_11["blocked_domains"] = ["tongdai111.vn", "custom-blocked.example"]
    policy_6_11["allowed_domains"] = []

    # NT6: tongdai111.vn khong bao gio bi chan ngay ca khi dua vao blocked_domains
    assert engine.evaluate("tongdai111.vn", policy_6_11)["action"] == "allow"
    assert engine.evaluate("sub.custom-blocked.example", policy_6_11)["action"] == "block"

    # Kiem tra toan bo nhom Phu luc
    dataset = json.loads((ROOT / "data" / "domain_categories.json").read_text(encoding="utf-8"))["domains"]
    edu_test = [d["domain"] for d in dataset if d["test_group"] == "education_fp_check"]
    social_test = [d["domain"] for d in dataset if d["test_group"] == "social_media_6_11"]
    mock_blocked = [d["domain"] for d in dataset if d["test_group"] == "mock_blocked_neutral"]

    fp_count = sum(1 for d in edu_test if engine.evaluate(d, policy_6_11)["action"] == "block")
    assert len(edu_test) == 20 and fp_count == 0, f"Duong tinh gia tren giao duc: {fp_count}/20"

    should_block = social_test + mock_blocked + list(DOH_ENDPOINTS)
    blocked_ok = sum(1 for d in should_block if engine.evaluate(d, policy_6_11)["action"] == "block")
    block_rate = blocked_ok * 100.0 / len(should_block)
    assert block_rate >= 95.0, f"Ty le chan chi dat {block_rate:.1f}% (<95%)"

    # SafeSearch DNS wire-packet check
    proxy = LocalDNSProxy(lambda: policy_6_11, lambda *a: None, lambda *a: None)
    q_pkt = make_dns_query("www.google.com", qtype=1)
    resp_pkt = proxy.handle_packet(q_pkt)
    assert resp_pkt is not None and b"forcesafesearch" in resp_pkt
    assert socket.inet_aton("216.239.38.120") in resp_pkt
    # Subdomain block NXDOMAIN check
    q_sub = make_dns_query("sub.blocked-sim-01.example", qtype=1)
    resp_sub = proxy.handle_packet(q_sub)
    assert resp_sub is not None and (struct.unpack("!H", resp_sub[2:4])[0] & 0x0F) == 3  # NXDOMAIN
    print(f"  [PASS] F2 DNS Proxy: {len(engine.domain_to_category)} domains, 0/20 education FP, {block_rate:.1f}% block rate, SafeSearch & DoH OK.")

    print("=== [5/6] Kiem thu LocalAgentStore: AES-GCM, Hang doi ngoai tuyen idempotency & Wipe ===")
    with tempfile.TemporaryDirectory() as td:
        store = LocalAgentStore(Path(td))
        store.save_credentials({"device_id": "dev-1", "access_token": "tok-secret"})
        loaded = store.load_credentials()
        assert loaded and loaded["access_token"] == "tok-secret"
        # Chong trung idempotency_key
        store.enqueue_event("app_stop", "geogebra.exe", 300, idempotency_key="same-key-1")
        store.enqueue_event("app_stop", "geogebra.exe", 300, idempotency_key="same-key-1")
        assert len(store.peek_events()) == 1
        store.wipe_activity_data()
        assert len(store.peek_events()) == 0
    print("  [PASS] LocalAgentStore encryption, offline idempotency & wipe OK.")

    print("=== [6/6] Kiem tra cu phap toan bo file Python trong du an ===")
    import py_compile
    py_files = list(ROOT.rglob("*.py"))
    for pf in py_files:
        py_compile.compile(str(pf), doraise=True)
    print(f"  [PASS] Da bien dich kiem tra cu phap thanh cong {len(py_files)} tep .py!")
    print("\n>>> TAT CA KIEM THU NGHIEP VU & BAO MAT DEU DAT 100%! <<<")


if __name__ == "__main__":
    run_tests()
