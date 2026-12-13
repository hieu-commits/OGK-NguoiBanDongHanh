"""Bo dem thoi gian su dung thuc (F1):
- Khong tinh khi may khoa hoac khong co thao tac > 5 phut (GetLastInputInfo)
- Kiem tra ma tran lich tuan 7x48 (khoa trong 5 giay neu ngoai khung gio)
- Canh bao 10, 5, 1 phut + an han 60 giay de luu bai
- Chong chinh dong ho he thong (time.monotonic() vs wall clock)
- Che do het han chinh sach ngoai tuyen sau N ngay (fail-safe degraded mode)
"""
from __future__ import annotations

import ctypes
import datetime
import os
import time
from typing import Any, Callable


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def get_idle_seconds() -> float:
    """Tra ve so giay khong co thao tac chuot/ban phim tren Windows."""
    if os.name != "nt":
        return 0.0
    try:
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            tick_count = ctypes.windll.kernel32.GetTickCount()
            elapsed_ms = (tick_count - lii.dwTime) & 0xFFFFFFFF
            return elapsed_ms / 1000.0
    except Exception:
        pass
    return 0.0


def is_workstation_locked() -> bool:
    """Kiem tra xem phien lam viec Windows dang khoa man hinh hay khong."""
    if os.name != "nt":
        return False
    try:
        user32 = ctypes.windll.user32
        hdesk = user32.OpenInputDesktop(0, False, 0x0100)
        if not hdesk:
            return True
        user32.CloseDesktop(hdesk)
        return False
    except Exception:
        return False


def lock_windows_workstation(dry_run: bool = False) -> bool:
    """Khoa man hinh an toan (NT6: khong bao gio chan cuoc goi khan cap cua OS)."""
    if dry_run or os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.user32.LockWorkStation())
    except Exception:
        return False


class ScreenTimeTracker:
    IDLE_THRESHOLD_SEC = 5 * 60  # Khong tinh khi idle > 5 phut (F1)
    GRACE_PERIOD_SEC = 60        # An han 60 giay luu bai (F1)
    WARNING_MARKS_MIN = (10, 5, 1)

    def __init__(
        self,
        on_event: Callable[[str, str, int], None],
        on_alert: Callable[[str, str, dict[str, Any]], None],
        dry_run_lock: bool = False,
    ) -> None:
        self.on_event = on_event
        self.on_alert = on_alert
        self.dry_run_lock = dry_run_lock

        self.used_sec_today: float = 0.0
        self.entertainment_sec_today: float = 0.0
        self.games_sec_today: float = 0.0
        self.current_day_key: str = datetime.date.today().isoformat()

        # Neo dong ho don dieu (chong lui dong ho he thong)
        self._last_mono: float = time.monotonic()
        self._last_wall: float = time.time()
        self._server_time_offset_sec: float = 0.0  # server_utc - local_wall_at_sync
        self.clock_tamper_count: int = 0

        self._warned_marks: set[int] = set()
        self._grace_started_mono: float | None = None
        self._break_until_mono: float | None = None

    def sync_server_time(self, server_utc_iso: str) -> None:
        try:
            srv_dt = datetime.datetime.fromisoformat(server_utc_iso.replace("Z", "+00:00"))
            self._server_time_offset_sec = srv_dt.timestamp() - time.time()
        except Exception:
            pass

    def grant_break(self, minutes: int) -> None:
        self._break_until_mono = time.monotonic() + max(1, minutes) * 60
        self.on_alert(
            "break_granted",
            f"Ba/mẹ đã tạm dừng đồng hồ {minutes} phút để con nghỉ ngơi.",
            {"minutes": minutes},
        )

    def reset_for_new_day_if_needed(self, trusted_now: datetime.datetime) -> None:
        day_key = trusted_now.date().isoformat()
        if day_key != self.current_day_key:
            self.current_day_key = day_key
            self.used_sec_today = 0.0
            self.entertainment_sec_today = 0.0
            self.games_sec_today = 0.0
            self._warned_marks.clear()
            self._grace_started_mono = None

    def trusted_local_now(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(time.time() + self._server_time_offset_sec)

    def is_within_schedule(self, policy: dict[str, Any], dt: datetime.datetime) -> bool:
        matrix = policy.get("schedule_matrix")
        if not matrix or len(matrix) != 7:
            return True
        day_idx = dt.weekday()  # 0 = T2 ... 6 = CN
        slot_idx = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
        row = matrix[day_idx]
        if len(row) != 48:
            return True
        return row[slot_idx] == "1"

    def get_today_quota_sec(self, policy: dict[str, Any], dt: datetime.datetime) -> int:
        is_weekend = dt.weekday() >= 5
        base_min = int(policy.get("weekend_quota_min" if is_weekend else "weekday_quota_min", 120))
        bonus_min = int(policy.get("bonus_minutes_today", 0))
        return max(60, (base_min + bonus_min) * 60)

    def check_clock_tampering(self, now_mono: float, now_wall: float) -> bool:
        """Phat hien lui/chinh dong ho he thong (F1: lui 3 gio -> quota khong tang, ghi su kien)."""
        delta_mono = now_mono - self._last_mono
        delta_wall = now_wall - self._last_wall
        drift = abs(delta_wall - delta_mono)

        # Neu chenh lech > 120 giay so voi dong ho don dieu (VD: lui 3 gio = -10800s)
        if delta_mono >= 0 and drift > 120.0:
            self.clock_tamper_count += 1
            # Bu lai offset de trusted_local_now khong bi danh lua
            self._server_time_offset_sec -= (delta_wall - delta_mono)
            self.on_event("quota_warning", f"clock_tamper_detected:{int(delta_wall - delta_mono)}s", 0)
            self.on_alert(
                "clock_tamper",
                "Phát hiện đồng hồ hệ thống vừa bị thay đổi. Thời gian sử dụng vẫn tính chính xác theo bộ đếm độc lập.",
                {"drift_sec": int(delta_wall - delta_mono)},
            )
            return True
        return False

    def tick(
        self,
        policy: dict[str, Any],
        now_mono: float | None = None,
        now_wall: float | None = None,
        idle_sec: float | None = None,
        screen_locked: bool | None = None,
        offline_days: float = 0.0,
    ) -> dict[str, Any]:
        """Goi dinh ky moi 1-5 giay de cap nhat bo dem va kiem tra quy tac F1."""
        m_now = time.monotonic() if now_mono is None else now_mono
        w_now = time.time() if now_wall is None else now_wall

        tampered = self.check_clock_tampering(m_now, w_now)
        delta_mono = max(0.0, m_now - self._last_mono)
        self._last_mono = m_now
        self._last_wall = w_now

        trusted_dt = self.trusted_local_now()
        self.reset_for_new_day_if_needed(trusted_dt)

        is_idle = (get_idle_seconds() if idle_sec is None else idle_sec) >= self.IDLE_THRESHOLD_SEC
        is_locked = is_workstation_locked() if screen_locked is None else screen_locked
        on_break = bool(self._break_until_mono and m_now < self._break_until_mono)
        paused = bool(policy.get("paused_today", False))

        # Che do het han chinh sach ngoai tuyen sau N ngay (fail-safe degraded mode)
        grace_days = int(policy.get("offline_grace_days", 3))
        offline_expired = offline_days >= grace_days

        if not is_idle and not is_locked and not on_break and not paused:
            self.used_sec_today += delta_mono

        quota_sec = self.get_today_quota_sec(policy, trusted_dt)
        remaining_sec = max(0.0, quota_sec - self.used_sec_today)
        in_schedule = self.is_within_schedule(policy, trusted_dt)

        action = "allow"
        reason = ""

        # 1. Ngoai khung gio cho phep 7x48 -> khoa trong 5 giay
        if not paused and not offline_expired and not in_schedule and not is_locked:
            action = "lock_outside_schedule"
            reason = "Hiện tại nằm ngoài khung giờ sử dụng máy theo lịch tuần của gia đình."
            self.on_event("locked", "outside_schedule", 0)
            self.on_alert("locked", reason, {"grace_sec": 5})
            lock_windows_workstation(self.dry_run_lock)

        # 2. Canh bao 10, 5, 1 phut
        elif not paused and remaining_sec > 0:
            rem_min = remaining_sec / 60.0
            for mark in self.WARNING_MARKS_MIN:
                if rem_min <= mark and mark not in self._warned_marks:
                    self._warned_marks.add(mark)
                    self.on_event("quota_warning", f"remaining_{mark}m", int(remaining_sec))
                    self.on_alert(
                        "quota_warning",
                        f"Còn {mark} phút dùng máy hôm nay. Con nhớ lưu bài dần nhé!",
                        {"remaining_min": mark},
                    )
            self._grace_started_mono = None

        # 3. Het han muc ngay -> an han 60 giay luu bai -> khoa may
        elif not paused and remaining_sec <= 0 and not is_locked:
            if self._grace_started_mono is None:
                self._grace_started_mono = m_now
                action = "grace_period"
                reason = "Đã hết thời gian dùng máy hôm nay. Con có 60 giây ân hạn để lưu bài!"
                self.on_event("quota_warning", "grace_60s_started", 0)
                self.on_alert("grace_period", reason, {"grace_sec": self.GRACE_PERIOD_SEC})
            elif (m_now - self._grace_started_mono) >= self.GRACE_PERIOD_SEC:
                action = "lock_quota_exceeded"
                reason = "Đã hết 60 giây ân hạn lưu bài. Hệ thống khóa màn hình theo hạn mức ngày."
                self.on_event("locked", "daily_quota_exceeded", int(self.used_sec_today))
                self.on_alert("locked", reason, {"grace_sec": 0})
                lock_windows_workstation(self.dry_run_lock)
            else:
                action = "grace_period"
                reason = f"Còn {int(self.GRACE_PERIOD_SEC - (m_now - self._grace_started_mono))}s ân hạn lưu bài."

        return {
            "action": action,
            "reason": reason,
            "tampered": tampered,
            "used_sec_today": int(self.used_sec_today),
            "quota_sec_today": quota_sec,
            "remaining_sec": int(remaining_sec),
            "in_schedule": in_schedule,
            "offline_degraded": offline_expired,
            "paused": paused,
        }
