"""OGK-Agent Tray UI (chay trong phien nguoi dung Windows - vuot Session 0 Isolation).
- NT1: Bieu tuong khay he thong luon hien thi, thong bao khi khoi dong.
- NT3: Hop thoai 'Xin them gio' va 'Con nghi trang nay bi chan nham'.
- NT4: Hien thi cua so giai thich ro ly do & ai dat luat khi chan app/web.
- NT5: Nut mo man hinh minh bach 'May cua Tre' (https://127.0.0.1:8443/child).
"""
from __future__ import annotations

import json
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, simpledialog
import urllib.request
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from agent.config import get_data_dir


class OGKTrayApp:
    def __init__(self, ipc_port: int = 18765, server_url: str = "https://127.0.0.1:8443") -> None:
        self.ipc_url = f"http://127.0.0.1:{ipc_port}"
        self.server_url = server_url.rstrip("/")
        self.token_path = get_data_dir() / "ipc_token.txt"
        self.state: dict = {}
        self._stop = False

    def _ipc_get(self, path: str) -> dict | None:
        if not self.token_path.exists():
            return None
        token = self.token_path.read_text(encoding="utf-8").strip()
        req = urllib.request.Request(f"{self.ipc_url}{path}", headers={"X-OGK-Local-Token": token})
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            return None

    def _ipc_post(self, path: str, payload: dict) -> dict | None:
        if not self.token_path.exists():
            return None
        token = self.token_path.read_text(encoding="utf-8").strip()
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.ipc_url}{path}",
            data=data,
            headers={"X-OGK-Local-Token": token, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:
            return None

    def show_popup(self, title: str, message: str) -> None:
        def _run():
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            messagebox.showinfo(title, message, parent=root)
            root.destroy()
        threading.Thread(target=_run, daemon=True).start()

    def dialog_extra_time(self) -> None:
        def _run():
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            mins = simpledialog.askinteger("Xin thêm giờ (NT3)", "Con muốn xin thêm bao nhiêu phút?", initialvalue=15, minvalue=5, maxvalue=120, parent=root)
            if mins:
                reason = simpledialog.askstring("Lý do của con", "Con hãy ghi lý do gửi tới ba/mẹ:", parent=root)
                if reason:
                    res = self._ipc_post("/ipc/request", {
                        "req_type": "extra_time",
                        "target": "Thời gian dùng máy",
                        "requested_minutes": mins,
                        "reason": reason,
                    })
                    messagebox.showinfo("Người Bạn Đồng Hành", "Đã gửi yêu cầu xin thêm giờ tới ba/mẹ!" if res and res.get("ok") else "Không thể gửi yêu cầu (kiểm tra kết nối).", parent=root)
            root.destroy()
        threading.Thread(target=_run, daemon=True).start()

    def dialog_wrong_block(self) -> None:
        def _run():
            root = tk.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            dom = simpledialog.askstring("Báo trang bị chặn nhầm (NT3)", "Nhập tên miền trang web:", parent=root)
            if dom:
                reason = simpledialog.askstring("Lý do", "Vì sao con cần vào trang này?", parent=root)
                if reason:
                    res = self._ipc_post("/ipc/request", {
                        "req_type": "unblock_domain",
                        "target": dom,
                        "requested_minutes": 0,
                        "reason": reason,
                    })
                    messagebox.showinfo("Người Bạn Đồng Hành", "Đã gửi báo cáo chặn nhầm tới ba/mẹ!" if res and res.get("ok") else "Không thể gửi yêu cầu.", parent=root)
            root.destroy()
        threading.Thread(target=_run, daemon=True).start()

    def _poll_loop(self, icon=None) -> None:
        while not self._stop:
            res = self._ipc_get("/ipc/status")
            if res:
                self.state = res.get("state", {})
                if self.state.get("server_url"):
                    self.server_url = str(self.state["server_url"]).rstrip("/")
                rem_min = self.state.get("remaining_sec", 0) // 60
                if icon is not None:
                    icon.title = f"Người Bạn Đồng Hành — Còn {rem_min} phút hôm nay (Đang chạy công khai)"
                for alert in res.get("alerts", []):
                    self.show_popup(f"Người Bạn Đồng Hành — {alert.get('kind', '')}", alert.get("message", ""))
            time.sleep(3)

    def run(self) -> None:
        try:
            import pystray  # type: ignore
            from PIL import Image, ImageDraw  # type: ignore
        except ImportError:
            print("[Tray UI] Chua cai pystray/Pillow. Chay cua so Tkinter du phong...")
            self._run_tk_fallback()
            return

        # Ve icon tron mau xanh ngoc (NT1 - luon hien thi cong khai)
        img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        draw.ellipse((4, 4, 60, 60), fill=(15, 118, 110, 255))
        draw.ellipse((20, 20, 44, 44), fill=(245, 158, 11, 255))

        menu = pystray.Menu(
            pystray.MenuItem("Mở màn hình Máy của Trẻ (Minh bạch)", lambda: webbrowser.open(f"{self.server_url}/child")),
            pystray.MenuItem("✋ Xin thêm giờ", lambda: self.dialog_extra_time()),
            pystray.MenuItem("🌐 Con nghĩ trang này bị chặn nhầm", lambda: self.dialog_wrong_block()),
            pystray.MenuItem("Thoát Tray UI", self._on_quit),
        )
        icon = pystray.Icon("OGKTray", img, "Người Bạn Đồng Hành (Đang chạy công khai)", menu)
        threading.Thread(target=self._poll_loop, args=(icon,), daemon=True).start()
        self.show_popup("Người Bạn Đồng Hành (NT1)", "Phần mềm đang chạy công khai để đồng hành cùng con hôm nay!")
        icon.run()

    def _on_quit(self, icon, _item) -> None:
        self._stop = True
        icon.stop()

    def _run_tk_fallback(self) -> None:
        root = tk.Tk()
        root.title("Người Bạn Đồng Hành — Tray UI (Công khai)")
        root.geometry("410x255")
        lbl = tk.Label(root, text="Đang chạy công khai (NT1)...", font=("Segoe UI", 11, "bold"), pady=12)
        lbl.pack()
        tk.Button(root, text="Mở màn hình Máy của Trẻ", command=lambda: webbrowser.open(f"{self.server_url}/child"), width=30).pack(pady=4)
        tk.Button(root, text="✋ Xin thêm giờ", command=self.dialog_extra_time, width=30).pack(pady=4)
        tk.Button(root, text="🌐 Báo trang bị chặn nhầm", command=self.dialog_wrong_block, width=30).pack(pady=4)
        tk.Label(root, text="SV thực hiện: Huỳnh Nhật Hiếu — MSSV: 24810205", font=("Segoe UI", 8), fg="#5b6967", pady=8).pack()
        threading.Thread(target=self._poll_loop, daemon=True).start()
        root.mainloop()


if __name__ == "__main__":
    OGKTrayApp().run()
