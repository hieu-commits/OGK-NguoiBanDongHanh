# CHÍNH SÁCH QUYỀN RIÊNG TƯ & MINH BẠCH DỮ LIỆU (PRIVACY.md)

**Sinh viên thực hiện:** Huỳnh Nhật Hiếu — MSSV: 24810205  
**Đơn vị:** Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS)  


**Sản phẩm:** OGK — *Người Bạn Đồng Hành* ("Công cụ đồng hành, không phải phần mềm theo dõi lén")  
**Cơ sở pháp lý tham chiếu:** Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân (ghi nhận sự đồng thuận của cha mẹ và minh bạch với trẻ khi ghép đôi thiết bị).

---

## 1. Bảng ánh xạ dữ liệu bắt buộc (F3 & NT2)

Mọi trường dữ liệu được lưu trong hệ thống đều có mục đích rõ ràng, tối thiểu hóa và tự động xóa sau **90 ngày** (đối với dữ liệu hoạt động). Những dữ liệu không giải thích được mục đích đều **đã loại bỏ hoàn toàn khỏi lược đồ**.

| Bảng / Trường dữ liệu | Mục đích thu thập | Thời hạn lưu | Ai xem được |
| :--- | :--- | :--- | :--- |
| `events.ts` | Dấu thời gian (UTC) để vẽ biểu đồ thời lượng theo ngày/tuần và tự động xóa sau 90 ngày. | 90 ngày (tự động xóa) | Phụ huynh sở hữu, Trẻ (`child-view`), Admin hệ thống |
| `events.device_id` | Định danh thiết bị Windows trong mô hình `1 phụ huynh : n trẻ : m thiết bị`. | 90 ngày (hoặc khi gỡ thiết bị) | Phụ huynh sở hữu, Trẻ (`child-view`), Admin |
| `events.child_id` | Gắn sự kiện với hồ sơ trẻ và áp dụng kiểm soát quyền sở hữu chống IDOR ở tầng SQL. | 90 ngày | Phụ huynh sở hữu, Trẻ (`child-view`), Admin |
| `events.type` | Phân loại 9 nhóm sự kiện hợp lệ (`app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`). | 90 ngày | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `events.subject` | **Chỉ lưu tên tệp thực thi ứng dụng hoặc tên miền cấp hai** (ví dụ `olm.vn`, `geogebra.exe`) để thống kê Top 10. **Cấm lưu URL đầy đủ, đường dẫn tệp hay tiêu đề cửa sổ.** | 90 ngày | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `events.duration_sec` | Thời lượng sử dụng tính bằng giây (loại trừ lúc khóa màn hình hoặc idle > 5 phút) để tổng hợp báo cáo. | 90 ngày | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `events.policy_id` | Truy vết phiên bản chính sách đã áp dụng tại thời điểm xảy ra sự kiện/chặn (NT4). | 90 ngày | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `events.idempotency_key` | Khóa UUID chống đếm trùng sự kiện khi OGK-Agent đồng bộ theo lô sau chế độ ngoại tuyến. | 90 ngày | Hệ thống nội bộ (Server/Agent) |
| `children.name`, `age`, `age_profile` | Áp dụng bộ quy tắc phù hợp lứa tuổi (6–8, 9–11, 12–14 tuổi) và lời chào thân thiện. | Cho đến khi phụ huynh xóa hồ sơ | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `children.consent_recorded_at`, `consent_note` | Ghi nhận thời điểm đồng thuận của cha mẹ và giải thích minh bạch với trẻ theo Nghị định 13/2023. | Cho đến khi xóa tài khoản | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `devices.fingerprint_hash`, `device_secret_hash` | Định danh an toàn thiết bị đã ghép đôi; luôn được băm SHA-256, không lưu giá trị gốc. | Cho đến khi thu hồi/gỡ thiết bị | Hệ thống nội bộ |
| `users.password_hash` | Xác thực đăng nhập bằng Argon2id/scrypt (tối thiểu 10 ký tự), không bao giờ lưu mật khẩu gốc. | Cho đến khi xóa tài khoản | Hệ thống nội bộ |
| `child_requests.*` | Ghi nhận yêu cầu *"Xin thêm giờ"* / *"Con nghĩ trang này bị chặn nhầm"* và phản hồi của phụ huynh (NT3). | Xóa khi nhấn *"Xóa toàn bộ dữ liệu của con tôi"* | Phụ huynh sở hữu, Trẻ (`child-view`) |
| `audit_logs.*` | Nhật ký kiểm toán minh bạch mọi thay đổi chính sách (`ai`, `lúc nào`, `IP`, `giá trị cũ -> mới`) để trẻ cùng kiểm tra (NT5). | 90 ngày / lưu kiểm toán gia đình | Phụ huynh sở hữu, Trẻ (`child-view`), Admin |

---

## 2. Danh mục dữ liệu TUYỆT ĐỐI KHÔNG THU THẬP (NT2 & Danh mục cấm)

1. **Không chụp ảnh màn hình**, không quay video màn hình, không bật webcam/micro.
2. **Không ghi lại phím gõ (keylogger)**, không đọc clipboard.
3. **Không đọc nội dung tin nhắn, email, tài liệu cá nhân**, không giải mã lưu lượng HTTPS (MITM TLS).
4. **Không lưu URL đầy đủ** (chỉ giữ tên miền cấp hai qua hàm `extract_second_level_domain`) và **không lưu tiêu đề cửa sổ (Window Title)**.
5. **Không gửi dữ liệu tới bất kỳ dịch vụ bên thứ ba nào** — toàn bộ lưu trữ chỉ nằm trên OGK-Server của gia đình/lab và bộ đệm SQLite cục bộ được bảo vệ bằng ACL + AES-GCM (DPAPI).

---

## 3. Quyền xóa dữ liệu & Phạm vi sử dụng hợp pháp (F3 & F5)

* **Tự động xóa sau 90 ngày:** Tác vụ nền `purge_expired_events()` tự động xóa toàn bộ bản ghi sự kiện quá 90 ngày.
* **Xóa theo yêu cầu tức thì:** Nút **"Xóa toàn bộ dữ liệu của con tôi"** xóa đồng thời trên `OGK-Server` và phát lệnh `wipe_data` qua WebSocket/Heartbeat để xóa sạch bộ đệm SQLite trên `OGK-Agent`.
* **Phạm vi sử dụng hợp pháp:** Phần mềm chỉ được phép cài đặt trên máy tính thuộc quyền quản lý hợp pháp của gia đình cho trẻ vị thành niên, **có giải thích công khai và biểu tượng khay hệ thống luôn hiển thị (NT1)**. Nếu không thể hiển thị biểu tượng ở chế độ nghiêm ngặt (`--strict-tray`), Agent sẽ tự dừng. Nghiêm cấm sử dụng để theo dõi người trưởng thành hoặc cài đặt trên máy của người khác khi chưa có sự đồng ý.
