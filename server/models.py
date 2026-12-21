"""Mo hinh du lieu SQLAlchemy: 1 phu huynh : n tre : m thiet bi (F4)
va luoc do su kien toi thieu (NT2 / F3).
"""
from __future__ import annotations

import datetime
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    Index,
)
from sqlalchemy.orm import relationship

from server.database import Base


def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class User(Base):
    """Tai khoan nguoi dung voi 3 vai tro: parent, child-view, admin (F5)."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="parent")  # parent | child-view | admin
    child_id = Column(Integer, ForeignKey("children.id", ondelete="SET NULL"), nullable=True)
    totp_secret_enc = Column(Text, nullable=True)  # Ma hoa AES-GCM
    totp_enabled = Column(Boolean, default=False, nullable=False)
    failed_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    children = relationship("Child", back_populates="parent", foreign_keys="Child.parent_id")


class UserSession(Base):
    """Phien dang nhap phia server (han 12 gio, huy triet de khi dang xuat)."""
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(128), unique=True, nullable=False, index=True)
    csrf_token = Column(String(128), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ip_address = Column(String(64), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User")


class Child(Base):
    """Ho so tre em (1 phu huynh : n tre)."""
    __tablename__ = "children"

    id = Column(Integer, primary_key=True, index=True)
    parent_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    age = Column(Integer, nullable=False, default=11)
    age_profile = Column(String(32), nullable=False, default="balanced_9_11")
    is_active = Column(Integer, nullable=False, default=1)
    consent_recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    consent_note = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    parent = relationship("User", back_populates="children", foreign_keys=[parent_id])
    devices = relationship("Device", back_populates="child", cascade="all, delete-orphan")
    policy = relationship("Policy", back_populates="child", uselist=False, cascade="all, delete-orphan")


class Device(Base):
    """Thiet bi Windows cua tre (1 tre : m thiet bi)."""
    __tablename__ = "devices"

    id = Column(String(36), primary_key=True)  # UUID
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    fingerprint_hash = Column(String(128), nullable=False)
    device_secret_hash = Column(String(128), nullable=False)  # Bam bi mat thiet bi (F5)
    access_token_hash = Column(String(128), nullable=True, index=True)
    access_expires_at = Column(DateTime(timezone=True), nullable=True)
    refresh_token_hash = Column(String(128), nullable=True, index=True)
    refresh_expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)
    status = Column(String(24), default="offline", nullable=False)  # online | offline | locked
    used_sec_today = Column(Integer, default=0, nullable=False)
    entertainment_sec_today = Column(Integer, default=0, nullable=False)
    games_sec_today = Column(Integer, default=0, nullable=False)
    last_policy_version = Column(Integer, default=0, nullable=False)
    last_heartbeat = Column(DateTime(timezone=True), nullable=True)
    enrolled_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    child = relationship("Child", back_populates="devices")


class EnrollmentCode(Base):
    """Ma ghep doi 8 ky tu co han 10 phut (ghi nhan dong thuan Nghi dinh 13/2023)."""
    __tablename__ = "enrollment_codes"

    id = Column(Integer, primary_key=True)
    code = Column(String(16), unique=True, nullable=False, index=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    parent_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_name = Column(String(120), nullable=False, default="PC-Cua-Con")
    consent_confirmed = Column(Boolean, default=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Policy(Base):
    """Chinh sach quan ly co phien ban va chu ky toan ven HMAC-SHA256 (F4)."""
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), unique=True, nullable=False)
    version = Column(Integer, default=1, nullable=False)
    weekday_quota_min = Column(Integer, default=120, nullable=False)
    weekend_quota_min = Column(Integer, default=150, nullable=False)
    entertainment_quota_min = Column(Integer, default=60, nullable=False)
    games_quota_min = Column(Integer, default=45, nullable=False)
    bonus_minutes_today = Column(Integer, default=0, nullable=False)
    paused_today = Column(Boolean, default=False, nullable=False)
    schedule_matrix_json = Column(Text, nullable=False)  # 7x48
    app_rules_json = Column(Text, nullable=False)
    web_categories_json = Column(Text, nullable=False)
    blocked_domains_json = Column(Text, nullable=False, default="[]")
    allowed_domains_json = Column(Text, nullable=False, default="[]")
    safesearch_enforced = Column(Boolean, default=True, nullable=False)
    offline_grace_days = Column(Integer, default=3, nullable=False)
    hmac_signature = Column(String(128), nullable=False, default="")
    updated_by = Column(String(64), nullable=False, default="system")
    updated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    child = relationship("Child", back_populates="policy")


class Event(Base):
    """Luoc do su kien bat buoc F3:
    ts, device_id, child_id, type, subject, duration_sec, policy_id (+ idempotency_key chong trung).
    KHONG luu URL day du, tieu de cua so, keystroke, anh chup man hinh (NT2).
    """
    __tablename__ = "events"

    id = Column(Integer, primary_key=True)
    ts = Column(DateTime(timezone=True), nullable=False, index=True)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False, index=True)
    type = Column(String(32), nullable=False, index=True)
    subject = Column(String(128), nullable=False)  # Ten ung dung hoac ten mien cap hai
    duration_sec = Column(Integer, default=0, nullable=False)
    policy_id = Column(Integer, nullable=False, default=1)
    idempotency_key = Column(String(64), unique=True, nullable=False, index=True)

    __table_args__ = (
        Index("ix_events_child_ts", "child_id", "ts"),
    )


class ChildRequest(Base):
    """Yeu cau tu tre: Xin them gio / Xin mo app / Bao trang bi chan nham (NT3)."""
    __tablename__ = "child_requests"

    id = Column(Integer, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    req_type = Column(String(32), nullable=False)  # extra_time | unblock_app | unblock_domain
    target = Column(String(128), nullable=False, default="")
    requested_minutes = Column(Integer, default=0, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String(20), default="pending", nullable=False)  # pending | approved | rejected
    parent_response = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class PendingCommand(Base):
    """Lenh khan tu xa: lock_now, unlock, add_time, break_15m, pause_today, wipe_data."""
    __tablename__ = "pending_commands"

    id = Column(Integer, primary_key=True)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    command = Column(String(32), nullable=False)
    payload_json = Column(Text, nullable=False, default="{}")
    issued_by = Column(String(64), nullable=False)
    status = Column(String(20), default="pending", nullable=False)  # pending | sent | acked
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    acked_at = Column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    """Nhat ky kiem toan moi thay doi luat (ai, luc nao, IP nao, cu -> moi). Tre duoc xem (NT5)."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_username = Column(String(64), nullable=False)
    actor_role = Column(String(20), nullable=False)
    ip_address = Column(String(64), nullable=False)
    action = Column(String(64), nullable=False)
    old_value_json = Column(Text, nullable=False, default="{}")
    new_value_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
