# OGK — Người Bạn Đồng Hành (Đồ án Lập trình Hệ thống & Mạng)

**Sinh viên thực hiện:** Huỳnh Nhật Hiếu — MSSV: 24810205  
**Đơn vị:** Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS)  


> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"**  
> Hiện thực đầy đủ kiến trúc `OGK-Server` (FastAPI + TLS 1.2+ + SQLite WAL) và `OGK-Agent` (Windows Service + DNS Proxy `127.0.0.1:53` + App SHA-256 + Tray UI), kèm **giao diện App Phụ huynh (`/parent`)** và **giao diện Máy của Trẻ (`/child`)** bám sát prototype.

---

## 1. Cấu trúc thư mục

```text
OGK_NguoiBanDongHanh/
├── server/
│   ├── main.py            # FastAPI: /auth, /enroll, /policy, /events, /commands, /reports, /audit, /ws
│   ├── models.py          # Mô hình 1 phụ huynh : n trẻ : m thiết bị + lược đồ Event chuẩn F3
│   ├── security.py        # Argon2id/scrypt, lockout 5 lần, CSRF, Session 12h, HMAC-SHA256, AES-GCM, anti-IDOR
│   ├── templates/         # Giao diện login.html, parent.html (7 tab), child.html (View của trẻ)
│   └── run.py             # Chạy Uvicorn với HTTPS TLS 1.2+
├── agent/
│   ├── service.py         # Windows Service (pywin32 LocalSystem) + chế độ Console + Heartbeat 60s + WS <5s
│   ├── time_tracker.py    # Đếm giờ thực (GetLastInputInfo/Lock), lịch 7x48, chống lùi đồng hồ 3h, ân hạn 60s
│   ├── app_controller.py  # psutil + SHA-256 (bắt đổi tên notepad.exe -> game.exe) + thông báo NT4
│   ├── dns_proxy.py       # DNS Proxy 127.0.0.1:53 (chặn subdomain, SafeSearch, DoH, danh sách NT6)
│   ├── local_store.py     # SQLite cục bộ + AES-GCM (Windows DPAPI) + hàng đợi ngoại tuyến idempotency
│   ├── ipc_server.py      # IPC 127.0.0.1:18765 có token cục bộ + giám sát Tray UI chống ẩn
│   └── tray_ui.py         # System Tray UI công khai (pystray + Tkinter)
├── data/
│   ├── domain_categories.json  # 250 tên miền sạch (6 nhóm + bộ 50 tên miền kiểm thử Phụ lục)
│   └── domain_categories.csv   # Bảng phân loại CSV nộp kèm báo cáo (F2)
├── scripts/
│   ├── generate_certs.py       # Tự tạo CA phòng lab + chứng chỉ TLS 1.2+ + SHA-256 pin
│   ├── install_service.ps1     # Cài Windows Service + SCM Recovery + NTFS ACL ProgramData
│   └── verify_all.py           # Kiểm thử tự động toàn bộ tiêu chí nghiệm thu F1-F5
└── PRIVACY.md                  # Bảng minh bạch dữ liệu bắt buộc (F3) & Nghị định 13/2023
```

---

## 2. Cài đặt & Chạy thử trên Windows 10/11 (khuyến nghị Python 3.11 hoặc 3.12)

### Bước 1: Tạo môi trường ảo và cài thư viện
Mở **PowerShell** tại thư mục dự án:
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Bước 2: Tạo chứng chỉ TLS 1.2+ và khởi chạy `OGK-Server`
```powershell
python scripts\generate_certs.py
python server\run.py --port 8443
```
Mở trình duyệt truy cập **`https://127.0.0.1:8443`** (nhấn *Advanced -> Proceed* vì là CA tự ký phòng lab).

**Tài khoản demo có sẵn (mật khẩu ≥ 10 ký tự theo F5):**
* **Phụ huynh (`parent`):** `phuhuynh` / `PhuHuynh@2026!` → mở giao diện **App Phụ huynh (`/parent`)** (có nút chuyển nhanh sang xem thử **Máy của Trẻ**).
* **Trẻ em (`child-view`):** `bean` / `BeAn@2026!` → mở riêng giao diện **Máy của Trẻ (`/child`)**, chỉ đọc báo cáo & nhật ký kiểm toán, có thể gửi yêu cầu *"Xin thêm giờ"* / *"Báo chặn nhầm"*, không thể sửa chính sách (`403 Forbidden`).
* **Quản trị (`admin`):** `admin` / `AdminOGK@2026!`

### Bước 3: Ghép đôi (Enrollment) & Chạy `OGK-Agent` + `Tray UI`
1. Trên **App Phụ huynh** → vào tab **Hồ sơ & Độ tuổi** → bấm **Tạo mã 8 ký tự** (có hạn 10 phút).
2. Mở 1 cửa sổ PowerShell mới (chạy **Run as Administrator** nếu muốn mở DNS Proxy cổng `53`):
```powershell
.venv\Scripts\Activate.ps1
# Ghép đôi lần đầu với mã 8 ký tự vừa tạo:
python -m agent.service --enroll XXXXXXXX --device-name "PC-Phong-hoc"

# Chạy Agent ở chế độ Console (dùng --dns-port 53 nếu chạy Admin, hoặc 5353 nếu user thường):
python -m agent.service --console --dns-port 53
```
3. Mở thêm 1 cửa sổ PowerShell (quyền User bình thường của trẻ) để chạy **Tray UI**:
```powershell
.venv\Scripts\Activate.ps1
python agent\tray_ui.py
```

---

## 3. Kiểm chứng nhanh các tiêu chí nghiệm thu (Demo & Vấn đáp)

Chạy bộ kiểm thử tự động:
```powershell
python scripts\verify_all.py
```

### Kiểm chứng thực tế khi chấm demo:
1. **F1 — Quota 3 phút & Chống lùi đồng hồ 3 giờ:**
   * Trên tab **Tổng quan**, nhấn **⚡ Đặt quota 3 phút (Demo F1)**. Agent đồng bộ và cảnh báo mốc 1 phút + 60 giây ân hạn trước khi khóa.
   * Thử lùi đồng hồ Windows đi 3 giờ: `ScreenTimeTracker` dùng `time.monotonic()` nên quota không tăng, đồng thời ghi sự kiện `clock_tamper_detected` lên server.
2. **F2 — Đổi tên `notepad.exe` → `game.exe` vẫn bị chặn:**
   * Tính SHA-256 của `notepad.exe` bằng lệnh `Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256`.
   * Vào tab **Ứng dụng & Khung giờ**, thêm quy tắc chặn kèm mã SHA-256 đó. Copy `notepad.exe` ra Desktop đổi tên thành `game.exe` và chạy thử → Agent lập tức đóng tiến trình và hiện popup giải thích NT4.
3. **F2 — Kiểm chứng DNS Proxy `127.0.0.1:53` & SafeSearch bằng `nslookup`:**
   ```powershell
   # Kiểm tra cưỡng chế SafeSearch (phải trả về forcesafesearch.google.com / 216.239.38.120):
   nslookup www.google.com 127.0.0.1

   # Kiểm tra chặn tên miền mô phỏng + tên miền con (trả về Non-existent domain):
   nslookup sub.blocked-sim-01.example 127.0.0.1

   # Kiểm tra chặn DoH endpoint:
   nslookup dns.google 127.0.0.1

   # Kiểm tra NT6 (không bao giờ chặn trang giáo dục / 111):
   nslookup olm.vn 127.0.0.1
   ```
4. **F4 — Lệnh khẩn WebSocket < 5 giây:**
   * Trên tab **Điều khiển từ xa**, nhấn **Cộng +15p**, **Cho nghỉ 15 phút**, hoặc **Khóa ngay** → quan sát Agent nhận lệnh và phản hồi tức thì dưới 1 giây.

---

## 4. Lập luận bảo vệ quyết định chính sách hết hạn ngoại tuyến (Vấn đáp)

Nhóm lựa chọn mô hình **Fail-Safe / Degraded Mode sau $N = 3$ ngày mất kết nối**:
* Trong 3 ngày đầu ngoại tuyến: Agent áp dụng đầy đủ chính sách đệm đã ký HMAC gần nhất, tiếp tục đếm giờ thực và lưu hàng đợi sự kiện kèm `idempotency_key` trong SQLite cục bộ.
* Sau quá 3 ngày không thể đồng bộ: Thay vì **fail-closed hoàn toàn** (khóa cứng máy làm gián đoạn việc học khi đi du lịch/mất mạng dài ngày, vi phạm tinh thần đồng hành & NT6) hoặc **fail-open hoàn toàn** (tắt sạch bộ lọc web khiến trẻ gặp rủi ro), Agent chuyển sang **degraded mode**: giữ nguyên DNS lọc web + SafeSearch + hạn mức ngày cơ bản + danh sách miễn chặn NT6, nới lỏng khóa cứng theo ma trận giờ và hiển thị thông báo công khai trên Tray UI nhắc kết nối mạng cùng phụ huynh.
