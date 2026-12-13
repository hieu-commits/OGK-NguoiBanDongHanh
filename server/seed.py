"""Khoi tao du lieu mau bam sat Prototype 'Nguoi Ban Dong Hanh' (Be An, 11 tuoi, PC-Phong-hoc)."""
from __future__ import annotations

import datetime
import hashlib
import json
import uuid
from sqlalchemy.orm import Session

from server.models import AuditLog, Child, ChildRequest, Device, Event, Policy, User, utcnow
from server.security import hash_password, sha256_hex, sign_policy
from shared.constants import AGE_PROFILES


def build_policy_dict(policy: Policy) -> dict:
    return {
        "policy_id": policy.id,
        "child_id": policy.child_id,
        "version": policy.version,
        "weekday_quota_min": policy.weekday_quota_min,
        "weekend_quota_min": policy.weekend_quota_min,
        "entertainment_quota_min": policy.entertainment_quota_min,
        "games_quota_min": policy.games_quota_min,
        "bonus_minutes_today": policy.bonus_minutes_today,
        "paused_today": policy.paused_today,
        "schedule_matrix": json.loads(policy.schedule_matrix_json),
        "app_rules": json.loads(policy.app_rules_json),
        "web_categories": json.loads(policy.web_categories_json),
        "blocked_domains": json.loads(policy.blocked_domains_json),
        "allowed_domains": json.loads(policy.allowed_domains_json),
        "safesearch_enforced": policy.safesearch_enforced,
        "offline_grace_days": policy.offline_grace_days,
        "updated_by": policy.updated_by,
        "updated_at": policy.updated_at.isoformat() if policy.updated_at else "",
    }


def resign_policy(policy: Policy) -> dict:
    payload = build_policy_dict(policy)
    sig = sign_policy(payload)
    policy.hmac_signature = sig
    payload["hmac_signature"] = sig
    return payload


def seed_demo_data(db: Session) -> None:
    if db.query(User).first() is not None:
        return

    now = utcnow()
    # 1. Parent + Admin accounts (password >= 10 chars per F5)
    parent = User(
        username="phuhuynh",
        full_name="Phụ huynh (Quản trị)",
        password_hash=hash_password("PhuHuynh@2026!"),
        role="parent",
        totp_enabled=True,
    )
    admin = User(
        username="admin",
        full_name="Quản trị hệ thống OGK",
        password_hash=hash_password("AdminOGK@2026!"),
        role="admin",
    )
    db.add_all([parent, admin])
    db.flush()

    # 2. Child profile (Be An, 11 tuoi)
    child = Child(
        parent_id=parent.id,
        name="Bé An",
        age=11,
        age_profile="balanced_9_11",
        consent_recorded_at=now - datetime.timedelta(days=10),
        consent_note="An đã được giải thích phần mềm làm gì và đồng ý theo Nghị định 13/2023. Con xem lại bất cứ lúc nào ở trang 'Phần mềm này làm gì?'.",
    )
    db.add(child)
    db.flush()

    # 3. Child-view account (vai tro child-view, gan chat voi child_id de chong IDOR)
    child_user = User(
        username="bean",
        full_name="Bé An",
        password_hash=hash_password("BeAn@2026!"),
        role="child-view",
        child_id=child.id,
    )
    db.add(child_user)

    # 4. Demo device (PC-Phong-hoc)
    demo_device_id = "pc-phong-hoc-001"
    device = Device(
        id=demo_device_id,
        child_id=child.id,
        name="PC-Phòng-học",
        fingerprint_hash=sha256_hex("DEMO-WIN11-PC-PHONG-HOC"),
        device_secret_hash=sha256_hex("demo-device-secret"),
        status="online",
        used_sec_today=105 * 60,  # 1g 45p / 2g (khop prototype!)
        entertainment_sec_today=45 * 60,  # Con 15p / 60p (khop prototype!)
        games_sec_today=0,
        last_policy_version=1,
        last_heartbeat=now,
    )
    db.add(device)

    # 5. Default policy (9-11 tuoi Can bang + App rules theo prototype)
    profile = AGE_PROFILES["balanced_9_11"]
    default_apps = [
        {
            "name": "Phần mềm học Toán",
            "exe_name": "geogebra.exe",
            "category": "education",
            "sha256": hashlib.sha256(b"demo-geogebra").hexdigest(),
            "publisher_valid": True,
            "allowed": True,
            "schedule_label": "Cả ngày · 06:00-21:00",
            "daily_limit_min": 0,
        },
        {
            "name": "Trình duyệt (đã lọc web)",
            "exe_name": "chrome.exe",
            "category": "browser",
            "sha256": hashlib.sha256(b"demo-chrome").hexdigest(),
            "publisher_valid": True,
            "allowed": True,
            "schedule_label": "Cả ngày, SafeSearch bật",
            "daily_limit_min": 0,
        },
        {
            "name": "Trình xem video",
            "exe_name": "vlc.exe",
            "category": "entertainment",
            "sha256": hashlib.sha256(b"demo-vlc").hexdigest(),
            "publisher_valid": True,
            "allowed": True,
            "schedule_label": "Tối đa 60 phút/ngày",
            "daily_limit_min": 60,
        },
        {
            "name": "Game xếp hình",
            "exe_name": "puzzle_game.exe",
            "category": "games",
            "sha256": hashlib.sha256(b"demo-puzzle").hexdigest(),
            "publisher_valid": True,
            "allowed": True,
            "schedule_label": "Chỉ T7-CN · 19:00-20:00",
            "daily_limit_min": 45,
        },
        {
            "name": "App nhắn tin lạ (Demo chặn SHA-256)",
            "exe_name": "unknown_chat.exe",
            "category": "entertainment",
            "sha256": hashlib.sha256(b"demo-unknown-chat").hexdigest(),
            "publisher_valid": False,
            "allowed": False,
            "schedule_label": "Bị chặn (không rõ nguồn)",
            "daily_limit_min": 0,
        },
    ]

    policy = Policy(
        child_id=child.id,
        version=1,
        weekday_quota_min=profile["weekday_quota_min"],
        weekend_quota_min=profile["weekend_quota_min"],
        entertainment_quota_min=profile["entertainment_quota_min"],
        games_quota_min=profile["games_quota_min"],
        schedule_matrix_json=json.dumps(profile["schedule_matrix"]),
        app_rules_json=json.dumps(default_apps, ensure_ascii=False),
        web_categories_json=json.dumps(profile["web_categories"]),
        blocked_domains_json=json.dumps(["blocked-sim-01.example", "social-forum-demo.example"]),
        allowed_domains_json=json.dumps(["olm.vn", "khanacademy.org"]),
        safesearch_enforced=True,
        offline_grace_days=3,
        updated_by="phuhuynh",
        updated_at=now,
    )
    db.add(policy)
    db.flush()
    resign_policy(policy)

    # 6. Seed 7 days of transparent usage events (chi sieu du lieu F3, khop bieu do prototype)
    weekly_minutes = [95, 80, 110, 70, 105, 150, 105]  # 7 ngay gan nhat
    sample_subjects = [
        ("app_stop", "geogebra.exe", 0.45),
        ("app_stop", "chrome.exe", 0.25),
        ("app_stop", "vlc.exe", 0.20),
        ("app_stop", "puzzle_game.exe", 0.10),
    ]
    for offset_idx, total_min in enumerate(weekly_minutes):
        day_ts = now - datetime.timedelta(days=(6 - offset_idx))
        for ev_type, subj, ratio in sample_subjects:
            dur = int(total_min * 60 * ratio)
            db.add(Event(
                ts=day_ts,
                device_id=demo_device_id,
                child_id=child.id,
                type=ev_type,
                subject=subj,
                duration_sec=dur,
                policy_id=policy.id,
                idempotency_key=f"seed-{offset_idx}-{subj}-{uuid.uuid4().hex[:8]}",
            ))

    for dom, etype in [
        ("olm.vn", "domain_query"),
        ("khanacademy.org", "domain_query"),
        ("wikipedia.org", "domain_query"),
        ("youtubekids.com", "domain_query"),
        ("facebook.com", "blocked_domain"),
        ("blocked-sim-01.example", "blocked_domain"),
    ]:
        db.add(Event(
            ts=now - datetime.timedelta(hours=1),
            device_id=demo_device_id,
            child_id=child.id,
            type=etype,
            subject=dom,
            duration_sec=0,
            policy_id=policy.id,
            idempotency_key=f"seed-dom-{dom}-{uuid.uuid4().hex[:8]}",
        ))

    # 7. Seed child requests (khop prototype!)
    db.add_all([
        ChildRequest(
            child_id=child.id,
            device_id=demo_device_id,
            req_type="extra_time",
            target="Thời gian dùng máy",
            requested_minutes=20,
            reason="Con cần hoàn thành bài thuyết trình nhóm môn Khoa học.",
            status="pending",
            created_at=now - datetime.timedelta(minutes=10),
        ),
        ChildRequest(
            child_id=child.id,
            device_id=demo_device_id,
            req_type="unblock_app",
            target="Game xếp hình",
            requested_minutes=30,
            reason="Con đã làm xong bài tập rồi ạ.",
            status="approved",
            parent_response="Ba đồng ý cho con chơi 30 phút nhé.",
            created_at=now - datetime.timedelta(days=1),
            resolved_at=now - datetime.timedelta(days=1) + datetime.timedelta(minutes=5),
        ),
    ])

    # 8. Seed transparent Audit Log (NT5 - tre cung duoc xem)
    db.add(AuditLog(
        child_id=child.id,
        actor_username="phuhuynh",
        actor_role="parent",
        ip_address="127.0.0.1",
        action="apply_age_profile",
        old_value_json=json.dumps({"age_profile": "strict_6_8"}, ensure_ascii=False),
        new_value_json=json.dumps({
            "age_profile": "balanced_9_11",
            "weekday_quota_min": 120,
            "safesearch_enforced": True,
        }, ensure_ascii=False),
        created_at=now - datetime.timedelta(days=2),
    ))

    db.commit()
