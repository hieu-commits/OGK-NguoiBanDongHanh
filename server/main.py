"""OGK-Server (FastAPI) — Nguoi Ban Dong Hanh.
Day du API: /auth, /enroll, /policy, /events, /commands, /reports, /audit, /requests, /ws
va 2 giao dien Web: App Phu huynh (/parent) + May cua Tre (/child).
"""
from __future__ import annotations
from typing import Optional

import asyncio
import datetime
import json
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from server.config import (
    BASE_DIR,
    DEVICE_ACCESS_TTL_MIN,
    DEVICE_REFRESH_TTL_DAYS,
    ENROLL_CODE_TTL_MIN,
    HMAC_SECRET,
    LOGIN_LOCKOUT_MIN,
    LOGIN_MAX_FAILURES,
    SESSION_TTL_HOURS,
    USE_HTTPS,
)
from server.database import Base, SessionLocal, engine, get_db
from server.models import (
    AuditLog,
    Child,
    ChildRequest,
    Device,
    EnrollmentCode,
    Event,
    PendingCommand,
    Policy,
    User,
    UserSession,
    utcnow,
)
from server.security import (
    api_rate_limiter,
    generate_enrollment_code,
    generate_token,
    hash_password,
    login_rate_limiter,
    sanitize_event_subject,
    sha256_hex,
    verify_password,
)
from server.seed import build_policy_dict, resign_policy, seed_demo_data
from server.ws_manager import ws_manager
from shared.constants import (
    AGE_PROFILES,
    DATA_RETENTION_DAYS,
    DOMAIN_CATEGORY_LABELS_VI,
    PERMANENT_SAFETY_ALLOWLIST,
    VALID_EVENT_TYPES,
)


def purge_expired_events() -> int:
    """Tu dong xoa su kien qua han luu tru 90 ngay (F3)."""
    db = SessionLocal()
    try:
        cutoff = utcnow() - datetime.timedelta(days=DATA_RETENTION_DAYS)
        deleted = db.query(Event).filter(Event.ts < cutoff).delete(synchronize_session=False)
        db.commit()
        return deleted
    finally:
        db.close()


async def _retention_loop() -> None:
    while True:
        try:
            purge_expired_events()
        except Exception:
            pass
        await asyncio.sleep(6 * 3600)


@asynccontextmanager

def _ensure_children_is_active_column():
    try:
        from sqlalchemy import inspect, text
        insp = inspect(engine)
        if "children" in insp.get_table_names():
            cols = {c["name"] for c in insp.get_columns("children")}
            if "is_active" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE children ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"))
    except Exception:
        pass

async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    _ensure_children_is_active_column()
    db = SessionLocal()
    try:
        seed_demo_data(db)
    finally:
        db.close()
    purge_expired_events()
    task = asyncio.create_task(_retention_loop())
    try:
        yield
    finally:
        task.cancel()


import os as _ogk_os
_OGK_DOCS = _ogk_os.getenv("OGK_ENABLE_DOCS", "0").strip().lower() in ("1", "true", "yes")
app = FastAPI(title="OGK — Người Bạn Đồng Hành",
    description="Hệ thống hỗ trợ quản lý việc sử dụng máy tính của trẻ em — Minh bạch & Đồng thuận | SV: Huỳnh Nhật Hiếu (MSSV: 24810205)",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if _OGK_DOCS else None,
    redoc_url="/redoc" if _OGK_DOCS else None,
    openapi_url="/openapi.json" if _OGK_DOCS else None,
)

templates = Jinja2Templates(directory=str(BASE_DIR / "server" / "templates"))
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "server" / "static")), name="static")


# ----------------- Helpers: Rate Limit, Auth, CSRF, Anti-IDOR -----------------

def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def rate_limit_and_security_headers(request: Request, call_next):
    ip = get_client_ip(request)
    if not api_rate_limiter.allow(ip):
        return JSONResponse({"detail": "Quá giới hạn tần suất yêu cầu (rate limit)."}, status_code=429)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def get_current_session(request: Request, db: Session = Depends(get_db)) -> UserSession | None:
    raw = request.cookies.get("ogk_session")
    if not raw:
        return None
    sess = db.query(UserSession).filter(UserSession.token_hash == sha256_hex(raw)).first()
    if not sess or sess.revoked:
        return None
    exp = sess.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if exp < utcnow():
        return None
    return sess


def require_session(sess: UserSession | None = Depends(get_current_session)) -> UserSession:
    if sess is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Vui lòng đăng nhập.")
    return sess


def require_csrf(request: Request, sess: UserSession = Depends(require_session)) -> UserSession:
    header_token = request.headers.get("X-CSRF-Token", "")
    if not header_token or header_token != sess.csrf_token:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token không hợp lệ.")
    return sess


def require_parent_or_admin(sess: UserSession = Depends(require_csrf)) -> UserSession:
    if sess.user.role not in ("parent", "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Chỉ phụ huynh hoặc quản trị viên có quyền thực hiện.")
    return sess


def get_owned_child_or_404(db: Session, user: User, child_id: int, require_write: bool = False) -> Child:
    """Chong IDOR o tang truy van (F5): luon rang buoc quyen so huu trong cau lenh SQL."""
    q = db.query(Child).filter(Child.id == child_id)
    if user.role == "admin":
        child = q.first()
    elif user.role == "parent":
        child = q.filter(Child.parent_id == user.id).first()
    elif user.role == "child-view":
        if require_write:
            raise HTTPException(status_code=403, detail="Tài khoản của trẻ không có quyền chỉnh sửa chính sách.")
        child = q.filter(Child.id == user.child_id).first()
    else:
        child = None

    if child is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ trẻ hoặc không có quyền truy cập.")
    return child


def require_device_auth(request: Request, db: Session = Depends(get_db)) -> Device:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Thiếu device access token.")
    token = auth[7:].strip()
    device = db.query(Device).filter(Device.access_token_hash == sha256_hex(token)).first()
    if not device or device.revoked:
        raise HTTPException(status_code=401, detail="Thiết bị chưa xác thực hoặc đã bị thu hồi.")
    exp = device.access_expires_at
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if exp and exp < utcnow():
        raise HTTPException(status_code=401, detail="Access token thiết bị đã hết hạn, vui lòng refresh.")
    return device


def record_audit(
    db: Session,
    child_id: int,
    user: User,
    ip: str,
    action: str,
    old_val: Any,
    new_val: Any,
) -> None:
    db.add(AuditLog(
        child_id=child_id,
        actor_username=user.username,
        actor_role=user.role,
        ip_address=ip,
        action=action,
        old_value_json=json.dumps(old_val, ensure_ascii=False),
        new_value_json=json.dumps(new_val, ensure_ascii=False),
    ))


# ----------------- Pydantic Schemas -----------------

class LoginPayload(BaseModel):
    username: str
    password: str


class RegisterPayload(BaseModel):
    username: str
    password: str
    full_name: str | None = None

class CreateChildPayload(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    age: int = Field(ge=4, le=17)
    age_profile: str = "balanced_9_11"


class EnrollCodeCreate(BaseModel):
    child_id: int
    device_name: str = Field(default="PC-Cua-Con", max_length=120)
    consent_confirmed: bool = True


class AgentEnrollPayload(BaseModel):
    code: str
    device_fingerprint: str
    device_name: str | None = None


class AgentRefreshPayload(BaseModel):
    device_id: str
    refresh_token: str


class PolicyUpdatePayload(BaseModel):
    weekday_quota_min: int | None = Field(default=None, ge=1, le=720)
    weekend_quota_min: int | None = Field(default=None, ge=1, le=720)
    entertainment_quota_min: int | None = Field(default=None, ge=0, le=720)
    games_quota_min: int | None = Field(default=None, ge=0, le=720)
    schedule_matrix: list[str] | None = None
    app_rules: list[dict[str, Any]] | None = None
    web_categories: dict[str, str] | None = None
    blocked_domains: list[str] | None = None
    allowed_domains: list[str] | None = None
    safesearch_enforced: bool | None = None
    age_profile: str | None = None
    offline_grace_days: int | None = Field(default=None, ge=1, le=14)


class HeartbeatPayload(BaseModel):
    policy_version: int
    used_sec_today: int = 0
    entertainment_sec_today: int = 0
    games_sec_today: int = 0
    status: str = "online"


class EventItem(BaseModel):
    ts: str
    type: str
    subject: str
    duration_sec: int = 0
    policy_id: int = 1
    idempotency_key: str


class EventBatchPayload(BaseModel):
    events: list[EventItem]


class CommandPayload(BaseModel):
    command: str  # lock_now | unlock | add_time | break_15m | pause_today
    minutes: int = 15
    reason: str = ""


class ChildRequestCreate(BaseModel):
    req_type: str = Field(pattern="^(extra_time|unblock_app|unblock_domain)$")
    target: str = ""
    requested_minutes: int = Field(default=15, ge=0, le=180)
    reason: str = Field(min_length=2, max_length=400)


class ChildRequestResolve(BaseModel):
    approve: bool
    parent_response: str = ""


# ----------------- Web Pages (Parent View & Child View) -----------------



@app.get("/about")
def project_about():
    return {
        "project": "OGK — Người Bạn Đồng Hành",
        "student_name": "Huỳnh Nhật Hiếu",
        "student_id": "24810205",
        "institution": "Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS)",
        "principles": ["NT1", "NT2", "NT3", "NT4", "NT5", "NT6"],
    }

@app.get("/", response_class=HTMLResponse)
def root_redirect(sess: UserSession | None = Depends(get_current_session)):
    if sess is None:
        return RedirectResponse("/login", status_code=302)
    if sess.user.role == "child-view":
        return RedirectResponse("/child", status_code=302)
    return RedirectResponse("/parent", status_code=302)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, sess: UserSession | None = Depends(get_current_session)):
    if sess is not None:
        return RedirectResponse("/child" if sess.user.role == "child-view" else "/parent", status_code=302)
    return templates.TemplateResponse(request, "login.html", {"use_https": USE_HTTPS})


@app.get("/parent", response_class=HTMLResponse)
def parent_dashboard(request: Request, sess: UserSession | None = Depends(get_current_session)):
    if sess is None:
        return RedirectResponse("/login", status_code=302)
    if sess.user.role == "child-view":
        return RedirectResponse("/child", status_code=302)
    return templates.TemplateResponse(request, "parent.html", {
        "user": sess.user,
        "csrf_token": sess.csrf_token,
        "permanent_allowlist": list(PERMANENT_SAFETY_ALLOWLIST),
        "category_labels": DOMAIN_CATEGORY_LABELS_VI,
    })


@app.get("/child", response_class=HTMLResponse)
def child_dashboard(
    request: Request,
    child_id: int | None = None,
    sess: UserSession | None = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    if sess is None:
        return RedirectResponse("/login", status_code=302)
    if sess.user.role == "child-view":
        target_child_id = sess.user.child_id
    else:
        if child_id is None:
            first_child = db.query(Child).filter(
                (Child.parent_id == sess.user.id) if sess.user.role == "parent" else True
            ).first()
            target_child_id = first_child.id if first_child else None
        else:
            target_child_id = get_owned_child_or_404(db, sess.user, child_id).id

    return templates.TemplateResponse(request, "child.html", {
        "user": sess.user,
        "csrf_token": sess.csrf_token,
        "child_id": target_child_id,
        "can_switch_parent": sess.user.role in ("parent", "admin"),
        "permanent_allowlist": list(PERMANENT_SAFETY_ALLOWLIST),
    })


# ----------------- /auth -----------------

@app.post("/auth/login")
def auth_login(payload: LoginPayload, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    if not login_rate_limiter.allow(ip):
        raise HTTPException(status_code=429, detail="Quá nhiều lần thử đăng nhập từ IP này.")

    user = db.query(User).filter(User.username == payload.username.strip()).first()
    if not user:
        raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu không đúng.")

    now = utcnow()
    if user.locked_until:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=datetime.timezone.utc)
        if lu > now:
            remain = int((lu - now).total_seconds() // 60) + 1
            raise HTTPException(status_code=423, detail=f"Tài khoản tạm khóa {remain} phút do nhập sai quá {LOGIN_MAX_FAILURES} lần.")

    if not verify_password(payload.password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= LOGIN_MAX_FAILURES:
            user.locked_until = now + datetime.timedelta(minutes=LOGIN_LOCKOUT_MIN)
            user.failed_attempts = 0
        db.commit()
        raise HTTPException(status_code=401, detail="Tên đăng nhập hoặc mật khẩu không đúng.")

    user.failed_attempts = 0
    user.locked_until = None

    raw_token = generate_token(32)
    csrf_token = generate_token(24)
    sess = UserSession(
        token_hash=sha256_hex(raw_token),
        csrf_token=csrf_token,
        user_id=user.id,
        ip_address=ip,
        expires_at=now + datetime.timedelta(hours=SESSION_TTL_HOURS),
    )
    db.add(sess)
    db.commit()

    is_secure = USE_HTTPS or request.url.scheme == "https"
    response.set_cookie(
        key="ogk_session",
        value=raw_token,
        httponly=True,
        secure=is_secure,
        samesite="lax",
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )
    return {
        "ok": True,
        "role": user.role,
        "full_name": user.full_name,
        "csrf_token": csrf_token,
        "redirect": "/child" if user.role == "child-view" else "/parent",
    }


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def auth_register(payload: RegisterPayload, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    if not api_rate_limiter.allow(ip):
        raise HTTPException(status_code=429, detail="Quá nhiều yêu cầu đăng ký từ IP này.")

    username = (payload.username or "").strip().lower()
    password = payload.password or ""
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Tên đăng nhập phải có tối thiểu 3 ký tự.")
    if len(password) < 10:
        raise HTTPException(status_code=400, detail="Mật khẩu phải có tối thiểu 10 ký tự (F5).")

    existing = db.query(User).filter(User.username == username).first()
    if existing:
        raise HTTPException(status_code=409, detail="Tên đăng nhập đã tồn tại.")

    try:
        pw_hash = hash_password(password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    full_name = (payload.full_name or "").strip() or username
    user = User(
        username=username,
        full_name=full_name,
        password_hash=pw_hash,
        role="parent",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    # REGISTER_AUDIT_HOOK
    try:
        log = AuditLog(
            actor=user.username,
            role=user.role,
            ip=ip,
            action="register_user",
            old_value=None,
            new_value={"username": user.username, "role": user.role},
        )
        db.add(log)
        db.commit()
    except Exception:
        db.rollback()
    return {"ok": True, "username": user.username, "role": user.role}

@app.post("/auth/logout")
def auth_logout(response: Response, sess: UserSession = Depends(require_csrf), db: Session = Depends(get_db)):
    sess.revoked = True
    db.commit()
    response.delete_cookie("ogk_session", path="/")
    return {"ok": True}


@app.get("/auth/me")
def auth_me(sess: UserSession = Depends(require_session)):
    return {
        "username": sess.user.username,
        "full_name": sess.user.full_name,
        "role": sess.user.role,
        "child_id": sess.user.child_id,
        "csrf_token": sess.csrf_token,
    }


# ----------------- Children & Devices (1 parent : n children : m devices) -----------------

@app.get("/api/children")
def list_children(sess: UserSession = Depends(require_session), db: Session = Depends(get_db)):
    if sess.user.role == "admin":
        kids = db.query(Child).all()
    elif sess.user.role == "parent":
        kids = db.query(Child).filter(Child.parent_id == sess.user.id).all()
    else:
        kids = db.query(Child).filter(Child.id == sess.user.child_id).all()

    out = []
    for c in kids:
        devs = []
        for d in c.devices:
            devs.append({
                "id": d.id,
                "name": d.name,
                "status": "online" if ws_manager.is_connected(d.id) else d.status,
                "ws_live": ws_manager.is_connected(d.id),
                "revoked": d.revoked,
                "used_sec_today": d.used_sec_today,
                "entertainment_sec_today": d.entertainment_sec_today,
                "games_sec_today": d.games_sec_today,
                "last_policy_version": d.last_policy_version,
                "last_heartbeat": d.last_heartbeat.isoformat() if d.last_heartbeat else None,
            })
        out.append({
            "id": c.id,
            "name": c.name,
            "age": c.age,
            "age_profile": c.age_profile,
            "is_active": int(getattr(c, "is_active", 1) if getattr(c, "is_active", 1) is not None else 1),
            "consent_recorded_at": c.consent_recorded_at.isoformat() if c.consent_recorded_at else None,
            "consent_note": c.consent_note,
            "devices": devs,
        })
    return {"children": out}


@app.post("/api/children")
def create_child(
    payload: CreateChildPayload,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    profile = AGE_PROFILES.get(payload.age_profile, AGE_PROFILES["balanced_9_11"])
    child = Child(
        parent_id=sess.user.id,
        name=payload.name.strip(),
        age=payload.age,
        age_profile=payload.age_profile,
        consent_note=f"{payload.name.strip()} đã được giải thích về phần mềm đồng hành và đồng thuận theo Nghị định 13/2023.",
    )
    db.add(child)
    db.flush()
    policy = Policy(
        child_id=child.id,
        version=1,
        weekday_quota_min=profile["weekday_quota_min"],
        weekend_quota_min=profile["weekend_quota_min"],
        entertainment_quota_min=profile["entertainment_quota_min"],
        games_quota_min=profile["games_quota_min"],
        schedule_matrix_json=json.dumps(profile["schedule_matrix"]),
        app_rules_json="[]",
        web_categories_json=json.dumps(profile["web_categories"]),
        safesearch_enforced=profile["safesearch_enforced"],
        updated_by=sess.user.username,
    )
    db.add(policy)
    db.flush()
    resign_policy(policy)
    record_audit(db, child.id, sess.user, get_client_ip(request), "create_child_profile", {}, {"name": child.name, "age": child.age})
    db.commit()
    return {"ok": True, "child_id": child.id}

@app.post("/api/children/{child_id}/toggle-active")
def toggle_child_active(
    child_id: int,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    current = int(getattr(child, "is_active", 1) if getattr(child, "is_active", 1) is not None else 1)
    new_val = 0 if current else 1
    child.is_active = new_val
    record_audit(
        db, child.id, sess.user, get_client_ip(request),
        "toggle_child_active", {"is_active": current}, {"is_active": new_val},
    )
    db.commit()
    return {"ok": True, "child_id": child.id, "is_active": new_val}


@app.delete("/api/children/{child_id}")
def delete_child_profile(
    child_id: int,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    snapshot = {"id": child.id, "name": child.name}

    dev_ids = [d.id for d in db.query(Device).filter(Device.child_id == child.id).all()]
    if dev_ids:
        db.query(PendingCommand).filter(PendingCommand.device_id.in_(dev_ids)).delete(synchronize_session=False)

    for model_name in ("EnrollmentCode", "Event", "Policy", "Device"):
        mdl = globals().get(model_name)
        if mdl is not None and hasattr(mdl, "child_id"):
            db.query(mdl).filter(mdl.child_id == child.id).delete(synchronize_session=False)

    db.query(User).filter(User.child_id == child.id).update({User.child_id: None}, synchronize_session=False)

    try:
        db.query(AuditLog).filter(AuditLog.child_id == child.id).delete(synchronize_session=False)
    except Exception:
        pass

    db.delete(child)
    db.commit()
    return {"ok": True, "deleted_child_id": child_id, "deleted": snapshot}



# ----------------- /enroll (Enrollment 8-char code + refresh + revoke) -----------------


class ChildUpdateIn(BaseModel):
    name: Optional[str] = None
    age: Optional[int] = None
    age_profile: Optional[str] = None


@app.patch("/api/children/{child_id}")
def update_child_profile(
    child_id: int,
    payload: ChildUpdateIn,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    before = {"name": child.name, "age": child.age, "age_profile": child.age_profile}

    if payload.name is not None:
        clean_name = payload.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Tên hồ sơ không được rỗng")
        child.name = clean_name
    if payload.age is not None:
        if payload.age < 1 or payload.age > 18:
            raise HTTPException(status_code=400, detail="Tuổi phải nằm trong khoảng 1..18")
        child.age = payload.age
    if payload.age_profile is not None:
        clean_profile = payload.age_profile.strip()
        if clean_profile:
            child.age_profile = clean_profile

    after = {"name": child.name, "age": child.age, "age_profile": child.age_profile}
    record_audit(
        db, child.id, sess.user, get_client_ip(request),
        "update_child_profile", before, after,
    )
    db.commit()
    db.refresh(child)
    return {
        "ok": True,
        "child": {
            "id": child.id,
            "name": child.name,
            "age": child.age,
            "age_profile": child.age_profile,
            "is_active": int(getattr(child, "is_active", 1) if getattr(child, "is_active", 1) is not None else 1),
        },
    }


@app.delete("/api/devices/{device_id}")
def delete_device(
    device_id: int,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    dev = db.query(Device).filter(Device.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    get_owned_child_or_404(db, sess.user, dev.child_id, require_write=True)

    snapshot = {"id": dev.id, "child_id": dev.child_id, "name": getattr(dev, "name", None)}
    db.query(PendingCommand).filter(PendingCommand.device_id == dev.id).delete(synchronize_session=False)
    record_audit(
        db, dev.child_id, sess.user, get_client_ip(request),
        "delete_device", snapshot, None,
    )
    db.delete(dev)
    db.commit()
    return {"ok": True, "deleted_device_id": device_id, "deleted": snapshot}

@app.post("/enroll/code")
def create_enroll_code(
    payload: EnrollCodeCreate,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, payload.child_id, require_write=True)
    if not payload.consent_confirmed:
        raise HTTPException(status_code=400, detail="Cần xác nhận sự đồng thuận của cha mẹ theo Nghị định 13/2023.")
    code = generate_enrollment_code()
    exp = utcnow() + datetime.timedelta(minutes=ENROLL_CODE_TTL_MIN)
    rec = EnrollmentCode(
        code=code,
        child_id=child.id,
        parent_id=sess.user.id,
        device_name=payload.device_name.strip() or "PC-Cua-Con",
        consent_confirmed=True,
        expires_at=exp,
    )
    db.add(rec)
    record_audit(db, child.id, sess.user, get_client_ip(request), "generate_enrollment_code", {}, {"device_name": rec.device_name, "expires_at": exp.isoformat()})
    db.commit()
    return {"code": code, "expires_at": exp.isoformat(), "ttl_minutes": ENROLL_CODE_TTL_MIN}


@app.post("/enroll")
def agent_enroll(payload: AgentEnrollPayload, db: Session = Depends(get_db)):
    rec = db.query(EnrollmentCode).filter(EnrollmentCode.code == payload.code.strip().upper()).first()
    if not rec or rec.used:
        raise HTTPException(status_code=400, detail="Mã ghép đôi không hợp lệ hoặc đã sử dụng.")
    exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=datetime.timezone.utc)
    if exp < utcnow():
        raise HTTPException(status_code=400, detail="Mã ghép đôi đã hết hạn (quá 10 phút).")

    now = utcnow()
    device_id = str(uuid.uuid4())
    access_token = generate_token(32)
    refresh_token = generate_token(40)
    device_secret = generate_token(24)

    device = Device(
        id=device_id,
        child_id=rec.child_id,
        name=(payload.device_name or rec.device_name).strip(),
        fingerprint_hash=sha256_hex(payload.device_fingerprint),
        device_secret_hash=sha256_hex(device_secret),
        access_token_hash=sha256_hex(access_token),
        access_expires_at=now + datetime.timedelta(minutes=DEVICE_ACCESS_TTL_MIN),
        refresh_token_hash=sha256_hex(refresh_token),
        refresh_expires_at=now + datetime.timedelta(days=DEVICE_REFRESH_TTL_DAYS),
        status="online",
        last_heartbeat=now,
    )
    rec.used = True
    db.add(device)
    db.commit()

    return {
        "device_id": device_id,
        "child_id": rec.child_id,
        "access_token": access_token,
        "access_expires_in_sec": DEVICE_ACCESS_TTL_MIN * 60,
        "refresh_token": refresh_token,
        "policy_hmac_secret": HMAC_SECRET,
    }


@app.post("/enroll/refresh")
def agent_refresh(payload: AgentRefreshPayload, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == payload.device_id).first()
    if not device or device.revoked or device.refresh_token_hash != sha256_hex(payload.refresh_token):
        raise HTTPException(status_code=401, detail="Refresh token không hợp lệ hoặc thiết bị đã thu hồi.")
    exp = device.refresh_expires_at
    if exp and exp.tzinfo is None:
        exp = exp.replace(tzinfo=datetime.timezone.utc)
    if exp and exp < utcnow():
        raise HTTPException(status_code=401, detail="Refresh token đã hết hạn.")

    access_token = generate_token(32)
    device.access_token_hash = sha256_hex(access_token)
    device.access_expires_at = utcnow() + datetime.timedelta(minutes=DEVICE_ACCESS_TTL_MIN)
    db.commit()
    return {"access_token": access_token, "access_expires_in_sec": DEVICE_ACCESS_TTL_MIN * 60}


@app.post("/api/devices/{device_id}/revoke")
async def revoke_device(
    device_id: str,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    get_owned_child_or_404(db, sess.user, device.child_id, require_write=True)
    device.revoked = True
    device.status = "revoked"
    record_audit(db, device.child_id, sess.user, get_client_ip(request), "revoke_device", {"revoked": False}, {"device_id": device_id, "revoked": True})
    db.commit()
    await ws_manager.send_command(device_id, {"command": "revoked", "reason": "Phụ huynh đã gỡ thiết bị."})
    return {"ok": True}


# ----------------- /policy -----------------

@app.get("/policy")
def get_policy_for_agent(device: Device = Depends(require_device_auth), db: Session = Depends(get_db)):
    policy = db.query(Policy).filter(Policy.child_id == device.child_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Chưa có chính sách cho trẻ.")
    data = build_policy_dict(policy)
    data["hmac_signature"] = policy.hmac_signature
    return data


@app.get("/api/policy/{child_id}")
def get_policy_web(child_id: int, sess: UserSession = Depends(require_session), db: Session = Depends(get_db)):
    child = get_owned_child_or_404(db, sess.user, child_id)
    policy = child.policy
    if not policy:
        raise HTTPException(status_code=404, detail="Chưa có chính sách.")
    data = build_policy_dict(policy)
    data["hmac_signature"] = policy.hmac_signature
    return data


@app.put("/api/policy/{child_id}")
async def update_policy(
    child_id: int,
    payload: PolicyUpdatePayload,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    policy = child.policy
    old_snapshot = build_policy_dict(policy)

    if payload.age_profile and payload.age_profile in AGE_PROFILES:
        prof = AGE_PROFILES[payload.age_profile]
        child.age_profile = payload.age_profile
        policy.weekday_quota_min = prof["weekday_quota_min"]
        policy.weekend_quota_min = prof["weekend_quota_min"]
        policy.entertainment_quota_min = prof["entertainment_quota_min"]
        policy.games_quota_min = prof["games_quota_min"]
        policy.web_categories_json = json.dumps(prof["web_categories"])
        policy.schedule_matrix_json = json.dumps(prof["schedule_matrix"])
        policy.safesearch_enforced = prof["safesearch_enforced"]

    if payload.weekday_quota_min is not None:
        policy.weekday_quota_min = payload.weekday_quota_min
    if payload.weekend_quota_min is not None:
        policy.weekend_quota_min = payload.weekend_quota_min
    if payload.entertainment_quota_min is not None:
        policy.entertainment_quota_min = payload.entertainment_quota_min
    if payload.games_quota_min is not None:
        policy.games_quota_min = payload.games_quota_min
    if payload.schedule_matrix is not None:
        if len(payload.schedule_matrix) != 7 or any(len(r) != 48 for r in payload.schedule_matrix):
            raise HTTPException(status_code=400, detail="Ma trận lịch tuần phải có kích thước 7x48.")
        policy.schedule_matrix_json = json.dumps(payload.schedule_matrix)
    if payload.app_rules is not None:
        policy.app_rules_json = json.dumps(payload.app_rules, ensure_ascii=False)
    if payload.web_categories is not None:
        policy.web_categories_json = json.dumps(payload.web_categories)
    if payload.blocked_domains is not None:
        # Bao ve NT6: khong cho phep chan ten mien trong danh sach mien chan vinh vien
        safe_blocked = [
            d.strip().lower() for d in payload.blocked_domains
            if d.strip() and not any(
                d.strip().lower() == safe or d.strip().lower().endswith("." + safe)
                for safe in PERMANENT_SAFETY_ALLOWLIST
            )
        ]
        policy.blocked_domains_json = json.dumps(safe_blocked)
    if payload.allowed_domains is not None:
        policy.allowed_domains_json = json.dumps([d.strip().lower() for d in payload.allowed_domains if d.strip()])
    if payload.safesearch_enforced is not None:
        policy.safesearch_enforced = payload.safesearch_enforced
    if payload.offline_grace_days is not None:
        policy.offline_grace_days = payload.offline_grace_days

    policy.version += 1
    policy.updated_by = sess.user.username
    policy.updated_at = utcnow()
    new_snapshot = resign_policy(policy)

    # Chi ghi diff gon gang vao AuditLog de tre va phu huynh de doc (NT5)
    old_summary = {k: old_snapshot[k] for k in ("version", "weekday_quota_min", "weekend_quota_min", "safesearch_enforced", "web_categories")}
    new_summary = {k: new_snapshot[k] for k in ("version", "weekday_quota_min", "weekend_quota_min", "safesearch_enforced", "web_categories")}
    record_audit(db, child.id, sess.user, get_client_ip(request), "update_policy", old_summary, new_summary)
    db.commit()

    # Day tin hieu cap nhat chinh sach tuc thi qua WebSocket
    for dev in child.devices:
        if not dev.revoked:
            await ws_manager.send_command(dev.id, {"command": "policy_updated", "version": policy.version})

    return new_snapshot


# ----------------- Agent Heartbeat, Events Batch & WebSocket -----------------

@app.post("/agent/heartbeat")
def agent_heartbeat(
    payload: HeartbeatPayload,
    device: Device = Depends(require_device_auth),
    db: Session = Depends(get_db),
):
    now = utcnow()
    device.last_heartbeat = now
    device.last_policy_version = payload.policy_version
    device.used_sec_today = max(0, payload.used_sec_today)
    device.entertainment_sec_today = max(0, payload.entertainment_sec_today)
    device.games_sec_today = max(0, payload.games_sec_today)
    device.status = payload.status

    policy = db.query(Policy).filter(Policy.child_id == device.child_id).first()
    pending = (
        db.query(PendingCommand)
        .filter(PendingCommand.device_id == device.id, PendingCommand.status == "pending")
        .order_by(PendingCommand.created_at.asc())
        .all()
    )
    cmds = []
    for c in pending:
        cmds.append({"id": c.id, "command": c.command, "payload": json.loads(c.payload_json)})
        c.status = "sent"
    db.commit()

    return {
        "server_utc": now.isoformat(),
        "policy_version": policy.version if policy else 1,
        "need_policy_sync": bool(policy and payload.policy_version != policy.version),
        "commands": cmds,
    }


@app.post("/events")
def ingest_events(
    payload: EventBatchPayload,
    device: Device = Depends(require_device_auth),
    db: Session = Depends(get_db),
):
    """Dong bo su kien theo lo co khoa chong trung idempotency_key (Che do ngoai tuyen + F3)."""
    inserted = 0
    skipped = 0
    for item in payload.events:
        if item.type not in VALID_EVENT_TYPES:
            continue
        exists = db.query(Event.id).filter(Event.idempotency_key == item.idempotency_key).first()
        if exists:
            skipped += 1
            continue
        try:
            ts = datetime.datetime.fromisoformat(item.ts.replace("Z", "+00:00"))
        except ValueError:
            ts = utcnow()
        db.add(Event(
            ts=ts,
            device_id=device.id,
            child_id=device.child_id,
            type=item.type,
            subject=sanitize_event_subject(item.type, item.subject),
            duration_sec=max(0, item.duration_sec),
            policy_id=item.policy_id,
            idempotency_key=item.idempotency_key[:64],
        ))
        inserted += 1
    db.commit()
    return {"inserted": inserted, "skipped_duplicates": skipped}


@app.websocket("/ws/agent/{device_id}")
async def agent_websocket(websocket: WebSocket, device_id: str, token: str = Query(...)):
    db = SessionLocal()
    try:
        device = db.query(Device).filter(Device.id == device_id).first()
        if not device or device.revoked or device.access_token_hash != sha256_hex(token):
            await websocket.close(code=4401)
            return
        device.status = "online"
        device.last_heartbeat = utcnow()
        db.commit()
    finally:
        db.close()

    await ws_manager.connect(device_id, websocket)
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
                if msg.get("type") == "ack" and msg.get("command_id"):
                    db2 = SessionLocal()
                    try:
                        cmd = db2.query(PendingCommand).filter(PendingCommand.id == msg["command_id"]).first()
                        if cmd:
                            cmd.status = "acked"
                            cmd.acked_at = utcnow()
                            db2.commit()
                    finally:
                        db2.close()
                elif msg.get("type") == "ping":
                    await websocket.send_text(json.dumps({"type": "pong", "server_utc": utcnow().isoformat()}))
            except Exception:
                pass
    except WebSocketDisconnect:
        ws_manager.disconnect(device_id)
        db3 = SessionLocal()
        try:
            dev = db3.query(Device).filter(Device.id == device_id).first()
            if dev and not dev.revoked:
                dev.status = "offline"
                db3.commit()
        finally:
            db3.close()


# ----------------- /commands (Dieu khien tu xa < 5s) -----------------

@app.post("/commands/{child_id}")
async def send_remote_command(
    child_id: int,
    payload: CommandPayload,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    allowed_cmds = {"lock_now", "unlock", "add_time", "break_15m", "pause_today"}
    if payload.command not in allowed_cmds:
        raise HTTPException(status_code=400, detail="Lệnh không hợp lệ.")
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    policy = child.policy

    old_val = {"bonus_minutes_today": policy.bonus_minutes_today, "paused_today": policy.paused_today}
    if payload.command == "add_time":
        policy.bonus_minutes_today += max(1, payload.minutes)
        policy.version += 1
        resign_policy(policy)
    elif payload.command == "pause_today":
        policy.paused_today = not policy.paused_today
        policy.version += 1
        resign_policy(policy)

    pushed_ws = 0
    queued = 0
    command_ids = []
    for dev in child.devices:
        if dev.revoked:
            continue
        cmd_payload = {"minutes": payload.minutes, "reason": payload.reason, "issued_by": sess.user.full_name}
        pc = PendingCommand(
            device_id=dev.id,
            command=payload.command,
            payload_json=json.dumps(cmd_payload, ensure_ascii=False),
            issued_by=sess.user.username,
        )
        db.add(pc)
        db.flush()
        command_ids.append(pc.id)
        sent = await ws_manager.send_command(dev.id, {
            "command_id": pc.id,
            "command": payload.command,
            "payload": cmd_payload,
        })
        if sent:
            pc.status = "sent"
            pushed_ws += 1
        else:
            queued += 1

        if payload.command in ("add_time", "pause_today", "unlock"):
            db.add(Event(
                ts=utcnow(),
                device_id=dev.id,
                child_id=child.id,
                type="override_granted",
                subject=payload.command,
                duration_sec=payload.minutes * 60 if payload.command == "add_time" else 0,
                policy_id=policy.id,
                idempotency_key=f"cmd-{pc.id}-{uuid.uuid4().hex[:8]}",
            ))

    new_val = {
        "command": payload.command,
        "minutes": payload.minutes,
        "bonus_minutes_today": policy.bonus_minutes_today,
        "paused_today": policy.paused_today,
    }
    record_audit(db, child.id, sess.user, get_client_ip(request), f"remote_command:{payload.command}", old_val, new_val)
    db.commit()
    return {"ok": True, "command_ids": command_ids, "pushed_realtime_ws": pushed_ws, "queued_for_heartbeat": queued, "paused_today": policy.paused_today, "bonus_minutes_today": policy.bonus_minutes_today}


# ----------------- /requests (NT3: Xin them gio / Bao chan nham) -----------------

@app.get("/api/requests/{child_id}")
def list_requests(child_id: int, sess: UserSession = Depends(require_session), db: Session = Depends(get_db)):
    get_owned_child_or_404(db, sess.user, child_id)
    rows = (
        db.query(ChildRequest)
        .filter(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "requests": [
            {
                "id": r.id,
                "req_type": r.req_type,
                "target": r.target,
                "requested_minutes": r.requested_minutes,
                "reason": r.reason,
                "status": r.status,
                "parent_response": r.parent_response,
                "created_at": r.created_at.isoformat(),
                "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            }
            for r in rows
        ]
    }


@app.post("/api/requests/{child_id}")
def create_child_request(
    child_id: int,
    payload: ChildRequestCreate,
    sess: UserSession = Depends(require_csrf),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id)
    first_dev = child.devices[0] if child.devices else None
    req = ChildRequest(
        child_id=child.id,
        device_id=first_dev.id if first_dev else None,
        req_type=payload.req_type,
        target=payload.target.strip() or ("Thời gian dùng máy" if payload.req_type == "extra_time" else "Trang web"),
        requested_minutes=payload.requested_minutes,
        reason=payload.reason.strip(),
    )
    db.add(req)
    if first_dev:
        db.add(Event(
            ts=utcnow(),
            device_id=first_dev.id,
            child_id=child.id,
            type="unlock_request",
            subject=sanitize_event_subject("domain_query" if payload.req_type == "unblock_domain" else "app_start", req.target),
            duration_sec=payload.requested_minutes * 60,
            policy_id=child.policy.id if child.policy else 1,
            idempotency_key=f"req-{uuid.uuid4().hex}",
        ))
    db.commit()
    return {"ok": True, "request_id": req.id}


@app.post("/agent/requests")
def create_child_request_from_agent(
    payload: ChildRequestCreate,
    device: Device = Depends(require_device_auth),
    db: Session = Depends(get_db),
):
    req = ChildRequest(
        child_id=device.child_id,
        device_id=device.id,
        req_type=payload.req_type,
        target=payload.target.strip() or "Thời gian dùng máy",
        requested_minutes=payload.requested_minutes,
        reason=payload.reason.strip(),
    )
    db.add(req)
    db.add(Event(
        ts=utcnow(),
        device_id=device.id,
        child_id=device.child_id,
        type="unlock_request",
        subject=sanitize_event_subject("domain_query" if payload.req_type == "unblock_domain" else "app_start", req.target),
        duration_sec=payload.requested_minutes * 60,
        policy_id=device.child.policy.id if device.child and device.child.policy else 1,
        idempotency_key=f"areq-{uuid.uuid4().hex}",
    ))
    db.commit()
    return {"ok": True, "request_id": req.id}


@app.post("/api/requests/{request_id}/resolve")
async def resolve_child_request(
    request_id: int,
    payload: ChildRequestResolve,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    req = db.query(ChildRequest).filter(ChildRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu.")
    child = get_owned_child_or_404(db, sess.user, req.child_id, require_write=True)
    req.status = "approved" if payload.approve else "rejected"
    req.parent_response = payload.parent_response.strip() or ("Phụ huynh đã duyệt." if payload.approve else "Phụ huynh chưa đồng ý lần này.")
    req.resolved_at = utcnow()

    policy = child.policy
    if payload.approve and policy:
        if req.req_type == "extra_time":
            policy.bonus_minutes_today += max(5, req.requested_minutes)
            policy.version += 1
            resign_policy(policy)
            for dev in child.devices:
                if not dev.revoked:
                    await ws_manager.send_command(dev.id, {
                        "command": "add_time",
                        "payload": {"minutes": max(5, req.requested_minutes), "reason": req.parent_response},
                    })
        elif req.req_type == "unblock_domain" and req.target:
            allowed = json.loads(policy.allowed_domains_json)
            dom = sanitize_event_subject("domain_query", req.target)
            if dom not in allowed:
                allowed.append(dom)
                policy.allowed_domains_json = json.dumps(allowed)
                policy.version += 1
                resign_policy(policy)
            for dev in child.devices:
                if not dev.revoked:
                    await ws_manager.send_command(dev.id, {"command": "policy_updated", "version": policy.version})

    record_audit(
        db,
        child.id,
        sess.user,
        get_client_ip(request),
        f"resolve_request:{req.status}",
        {"request_id": req.id, "req_type": req.req_type, "target": req.target},
        {"status": req.status, "parent_response": req.parent_response},
    )
    db.commit()
    return {"ok": True, "status": req.status}


# ----------------- /reports & /audit (F3 + NT5 Minh bach 2 chieu) -----------------

@app.get("/reports/{child_id}")
def get_reports(
    child_id: int,
    sess: UserSession = Depends(require_session),
    db: Session = Depends(get_db),
):
    child = get_owned_child_or_404(db, sess.user, child_id)
    policy = child.policy
    now = utcnow()
    seven_days_ago = now - datetime.timedelta(days=7)

    events = (
        db.query(Event)
        .filter(Event.child_id == child.id, Event.ts >= seven_days_ago)
        .all()
    )

    # 7-day usage chart
    day_buckets: dict[str, int] = {}
    for i in range(6, -1, -1):
        d = (now - datetime.timedelta(days=i)).date().isoformat()
        day_buckets[d] = 0

    app_totals: dict[str, int] = {}
    domain_counts: dict[str, int] = {}
    blocked_apps = 0
    blocked_domains = 0

    for e in events:
        dkey = e.ts.date().isoformat()
        if e.type == "app_stop":
            if dkey in day_buckets:
                day_buckets[dkey] += e.duration_sec
            app_totals[e.subject] = app_totals.get(e.subject, 0) + e.duration_sec
        elif e.type == "domain_query":
            domain_counts[e.subject] = domain_counts.get(e.subject, 0) + 1
        elif e.type == "blocked_app":
            blocked_apps += 1
        elif e.type == "blocked_domain":
            blocked_domains += 1
            domain_counts[e.subject] = domain_counts.get(e.subject, 0) + 1

    # Map app names/categories from policy
    app_rules = json.loads(policy.app_rules_json) if policy else []
    exe_meta = {r.get("exe_name", "").lower(): r for r in app_rules}

    top_apps = sorted(app_totals.items(), key=lambda x: x[1], reverse=True)[:10]
    top_apps_out = []
    cat_sec = {"education": 0, "browser": 0, "entertainment": 0, "games": 0}
    for exe, sec in top_apps:
        meta = exe_meta.get(exe.lower(), {})
        cat = meta.get("category", "education")
        cat_sec[cat] = cat_sec.get(cat, 0) + sec
        top_apps_out.append({
            "subject": exe,
            "label": meta.get("name", exe),
            "category": cat,
            "duration_sec": sec,
            "duration_min": round(sec / 60),
        })

    total_cat = sum(cat_sec.values()) or 1
    category_distribution = [
        {"key": k, "pct": round(v * 100 / total_cat), "minutes": round(v / 60)}
        for k, v in cat_sec.items()
    ]

    top_domains = [
        {"domain": dom, "count": cnt}
        for dom, cnt in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    ]

    # Today's live quota calculation
    is_weekend = now.weekday() >= 5
    base_quota_min = (policy.weekend_quota_min if is_weekend else policy.weekday_quota_min) if policy else 120
    total_quota_min = base_quota_min + (policy.bonus_minutes_today if policy else 0)
    used_sec_today = sum(d.used_sec_today for d in child.devices if not d.revoked)
    ent_sec_today = sum(d.entertainment_sec_today for d in child.devices if not d.revoked)
    used_min_today = round(used_sec_today / 60)
    ent_used_min = round(ent_sec_today / 60)
    ent_quota_min = policy.entertainment_quota_min if policy else 60
    pending_req_count = db.query(func.count(ChildRequest.id)).filter(
        ChildRequest.child_id == child.id, ChildRequest.status == "pending"
    ).scalar()

    day_names = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"]
    daily_series = []
    for iso_d, sec in day_buckets.items():
        dt = datetime.date.fromisoformat(iso_d)
        daily_series.append({
            "date": iso_d,
            "label": day_names[dt.weekday()],
            "minutes": round(sec / 60),
            "is_weekend": dt.weekday() >= 5,
        })

    return {
        "child": {
            "id": child.id,
            "name": child.name,
            "age": child.age,
            "age_profile": child.age_profile,
            "consent_recorded_at": child.consent_recorded_at.isoformat() if child.consent_recorded_at else None,
            "consent_note": child.consent_note,
        },
        "today": {
            "used_min": used_min_today,
            "quota_min": total_quota_min,
            "remaining_min": max(0, total_quota_min - used_min_today),
            "entertainment_used_min": ent_used_min,
            "entertainment_quota_min": ent_quota_min,
            "entertainment_remaining_min": max(0, ent_quota_min - ent_used_min),
            "paused_today": policy.paused_today if policy else False,
            "pending_requests": pending_req_count,
        },
        "daily_series": daily_series,
        "top_apps": top_apps_out,
        "top_domains": top_domains,
        "category_distribution": category_distribution,
        "blocked_counts": {"apps": blocked_apps, "domains": blocked_domains},
        "retention_days": DATA_RETENTION_DAYS,
    }


@app.get("/audit/{child_id}")
def get_audit_logs(
    child_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    sess: UserSession = Depends(require_session),
    db: Session = Depends(get_db),
):
    """Nhat ky kiem toan — ca phu huynh va tre em (child-view) deu xem duoc (NT5)."""
    get_owned_child_or_404(db, sess.user, child_id)
    total = db.query(func.count(AuditLog.id)).filter(AuditLog.child_id == child_id).scalar()
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.child_id == child_id)
        .order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "items": [
            {
                "id": r.id,
                "actor": r.actor_username,
                "role": r.actor_role,
                "ip": r.ip_address,
                "action": r.action,
                "old_value": json.loads(r.old_value_json),
                "new_value": json.loads(r.new_value_json),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@app.post("/api/demo/seed-usage/{child_id}")
def seed_demo_usage(
    child_id: int,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    """Tao du lieu mau 7 ngay (app_stop) de bieu do hien thi dep khi demo."""
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    if not child.devices:
        raise HTTPException(status_code=400, detail="Can ghep doi it nhat 1 thiet bi truoc khi tao du lieu mau.")

    dev = child.devices[0]
    policy_id = child.policy.id if child.policy else 1
    now = utcnow()
    sample_days = [
        (6, [("chrome.exe", 2400), ("word.exe", 1800)]),
        (5, [("chrome.exe", 3000), ("code.exe", 1500)]),
        (4, [("word.exe", 2100), ("notepad.exe", 900)]),
        (3, [("chrome.exe", 3600), ("code.exe", 2400)]),
        (2, [("chrome.exe", 1800), ("word.exe", 2700)]),
        (1, [("chrome.exe", 4200), ("notepad.exe", 1200)]),
        (0, [("chrome.exe", 1500), ("code.exe", 1200)]),
    ]

    inserted = 0
    for days_ago, apps in sample_days:
        ts = now - datetime.timedelta(days=days_ago, hours=1)
        for app_name, dur in apps:
            ikey = f"demo-seed-{child.id}-{ts.date().isoformat()}-{app_name}"
            if db.query(Event).filter(Event.idempotency_key == ikey).first():
                continue
            db.add(Event(
                ts=ts,
                device_id=dev.id,
                child_id=child.id,
                type="app_stop",
                subject=app_name,
                duration_sec=dur,
                policy_id=policy_id,
                idempotency_key=ikey,
            ))
            inserted += 1

    db.commit()
    return {"ok": True, "inserted": inserted}


@app.delete("/reports/{child_id}/all-data")
async def erase_all_child_data(
    child_id: int,
    request: Request,
    sess: UserSession = Depends(require_parent_or_admin),
    db: Session = Depends(get_db),
):
    """F3: Nut 'Xoa toan bo du lieu cua con toi' — xoa dong thoi tren server va gui lenh xoa cache tren agent."""
    child = get_owned_child_or_404(db, sess.user, child_id, require_write=True)
    deleted_events = db.query(Event).filter(Event.child_id == child.id).delete(synchronize_session=False)
    deleted_reqs = db.query(ChildRequest).filter(ChildRequest.child_id == child.id).delete(synchronize_session=False)

    for dev in child.devices:
        dev.used_sec_today = 0
        dev.entertainment_sec_today = 0
        dev.games_sec_today = 0
        if not dev.revoked:
            pc = PendingCommand(
                device_id=dev.id,
                command="wipe_data",
                payload_json=json.dumps({"reason": "Phụ huynh yêu cầu xóa toàn bộ dữ liệu theo quyền riêng tư (F3)."}),
                issued_by=sess.user.username,
            )
            db.add(pc)
            db.flush()
            if await ws_manager.send_command(dev.id, {"command_id": pc.id, "command": "wipe_data", "payload": {}}):
                pc.status = "sent"

    record_audit(
        db,
        child.id,
        sess.user,
        get_client_ip(request),
        "erase_all_child_data",
        {"events_count": deleted_events, "requests_count": deleted_reqs},
        {"events_count": 0, "requests_count": 0},
    )
    db.commit()
    return {"ok": True, "deleted_events": deleted_events, "deleted_requests": deleted_reqs}


# --- OGK_API_COMMANDS_LIST ---
@app.get("/api/commands/{child_id}")
def list_child_commands(child_id: int, request: Request, db: Session = Depends(get_db)):
    sess = get_current_session(request, db)
    if not sess or not getattr(sess, "user", None):
        raise HTTPException(status_code=401, detail="Chưa đăng nhập")
    user = sess.user
    child = db.query(Child).filter(Child.id == child_id).first()
    if not child:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ trẻ")
    owner_id = getattr(child, "parent_id", None)
    if owner_id is None:
        owner_id = getattr(child, "owner_id", None)
    if getattr(user, "role", None) != "admin" and owner_id != user.id:
        raise HTTPException(status_code=403, detail="Không có quyền truy cập hồ sơ này")
    devices = db.query(Device).filter(Device.child_id == child_id).all()
    dev_ids = [d.id for d in devices]
    if not dev_ids:
        return {"commands": []}
    rows = (
        db.query(PendingCommand)
        .filter(PendingCommand.device_id.in_(dev_ids))
        .order_by(PendingCommand.id.desc())
        .limit(15)
        .all()
    )
    items = []
    for r in rows:
        created = getattr(r, "created_at", None)
        acked = getattr(r, "acked_at", None)
        items.append({
            "id": r.id,
            "device_id": r.device_id,
            "command": r.command,
            "status": r.status,
            "created_at": created.isoformat() if hasattr(created, "isoformat") else (str(created) if created else None),
            "acked_at": acked.isoformat() if hasattr(acked, "isoformat") else (str(acked) if acked else None),
        })
    return {"commands": items}

@app.post("/commands/{command_id}/ack")
def ack_command(
    command_id: int,
    payload: dict,
    request: Request,
    sess: UserSession | None = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    device_id = (payload or {}).get("device_id")
    if sess is None and not device_id:
        raise HTTPException(status_code=401, detail="Thiếu xác thực thiết bị hoặc phiên.")

    pc = db.query(PendingCommand).filter(PendingCommand.id == command_id).first()
    if not pc:
        raise HTTPException(status_code=404, detail="Không tìm thấy lệnh.")
    if device_id and pc.device_id != device_id:
        raise HTTPException(status_code=403, detail="Lệnh không thuộc thiết bị này.")

    # Idempotency: nếu đã acked rồi thì trả về OK luôn, không ghi đè
    if pc.status == "acked":
        return {
            "ok": True,
            "command_id": pc.id,
            "status": pc.status,
            "already_acked": True,
        }

    pc.status = "acked"
    if hasattr(pc, "acked_at"):
        pc.acked_at = utcnow()
    db.commit()
    return {
        "ok": True,
        "command_id": pc.id,
        "device_id": pc.device_id,
        "status": pc.status,
        "already_acked": False,
        "applied_version": (payload or {}).get("applied_version"),
        "result_note": (payload or {}).get("result_note", "ok"),
    }
