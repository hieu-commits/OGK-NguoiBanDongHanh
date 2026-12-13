"""Kiem soat ung dung theo ten tien trinh kem ma bam SHA-256 (F2).
Doi ten notepad.exe -> game.exe van bi nhan dien dung qua SHA-256!
Khi chan: ket thuc tien trinh va gui giai thich minh bach len Tray UI (NT4).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Callable


def compute_file_sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception:
        return None


class AppController:
    def __init__(
        self,
        on_event: Callable[[str, str, int], None],
        on_alert: Callable[[str, str, dict[str, Any]], None],
        dry_run: bool = False,
    ) -> None:
        self.on_event = on_event
        self.on_alert = on_alert
        self.dry_run = dry_run
        # Cache (exe_path, size, mtime_ns) -> sha256 de giam tai CPU
        self._hash_cache: dict[tuple[str, int, int], str] = {}
        self._active_pids: dict[int, tuple[str, float]] = {}

    def get_cached_sha256(self, exe_path: str) -> str | None:
        if not exe_path:
            return None
        try:
            st = os.stat(exe_path)
            key = (exe_path.lower(), st.st_size, st.st_mtime_ns)
            if key in self._hash_cache:
                return self._hash_cache[key]
            digest = compute_file_sha256(exe_path)
            if digest:
                self._hash_cache[key] = digest
            return digest
        except Exception:
            return None

    def match_blocked_rule(
        self,
        proc_name: str,
        exe_path: str | None,
        app_rules: list[dict[str, Any]],
    ) -> tuple[dict[str, Any] | None, str]:
        """Doi chieu ung dung bi chan theo SHA-256 (uu tien, chong doi ten) hoac ten tep."""
        blocked_rules = [r for r in app_rules if not r.get("allowed", True)]
        if not blocked_rules:
            return None, ""

        file_hash = self.get_cached_sha256(exe_path) if exe_path else None
        pname_l = (proc_name or "").lower()

        for rule in blocked_rules:
            rule_sha = (rule.get("sha256") or "").strip().lower()
            rule_exe = (rule.get("exe_name") or "").strip().lower()
            if rule_sha and file_hash and rule_sha == file_hash:
                return rule, "sha256"
            if rule_exe and pname_l == rule_exe:
                return rule, "exe_name"
        return None, ""

    def scan_and_enforce(self, policy: dict[str, Any]) -> list[dict[str, Any]]:
        """Quet danh sach tien trinh dang chay bang psutil va thuc thi chinh sach chan."""
        try:
            import psutil  # type: ignore
        except ImportError:
            return []

        rules = policy.get("app_rules") or []
        updated_by = policy.get("updated_by", "Phụ huynh")
        actions: list[dict[str, Any]] = []

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                pname = info.get("name") or ""
                exe_path = info.get("exe")
                rule, match_by = self.match_blocked_rule(pname, exe_path, rules)
                if rule is not None:
                    if not self.dry_run:
                        proc.terminate()
                    reason = (
                        f"Ứng dụng '{rule.get('name', pname)}' đang bị chặn theo quy tắc của {updated_by} "
                        f"(nhận diện qua {'mã băm SHA-256 chống đổi tên' if match_by == 'sha256' else 'tên tiến trình'})."
                    )
                    self.on_event("blocked_app", pname, 0)
                    self.on_alert(
                        "blocked_app",
                        reason,
                        {
                            "app_name": rule.get("name", pname),
                            "exe_name": pname,
                            "match_by": match_by,
                            "set_by": updated_by,
                        },
                    )
                    actions.append({"pid": info["pid"], "name": pname, "match_by": match_by})
            except Exception:
                continue
        return actions
