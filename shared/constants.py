"""Hằng số dùng chung giữa OGK-Server và OGK-Agent.
Tuân thủ 6 nguyên tắc thiết kế minh bạch (NT1-NT6) và đặc tả F1-F5.
"""
from __future__ import annotations

# NT6: Danh sách miễn chặn vĩnh viễn (bất biến, ưu tiên cao nhất)
PERMANENT_SAFETY_ALLOWLIST: tuple[str, ...] = (
    "tongdai111.vn",
    "111.gov.vn",
    "bvte.gov.vn",
    "moet.gov.vn",
    "moh.gov.vn",
    "bocongan.gov.vn",
    "chinhphu.vn",
    "vnedu.vn",
    "olm.vn",
    "vio.edu.vn",
    "hcmus.edu.vn",
    "khoahoc.tv",
    "khanacademy.org",
    "wikipedia.org",
)

# 5 điểm cuối DoH phổ biến (Phụ lục kiểm thử F2)
DOH_ENDPOINTS: tuple[str, ...] = (
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
)

# Cưỡng chế SafeSearch bằng bản ghi DNS (F2)
SAFESEARCH_OVERRIDES: dict[str, dict[str, str]] = {
    "google.com": {"cname": "forcesafesearch.google.com", "ip": "216.239.38.120"},
    "www.google.com": {"cname": "forcesafesearch.google.com", "ip": "216.239.38.120"},
    "google.com.vn": {"cname": "forcesafesearch.google.com", "ip": "216.239.38.120"},
    "www.google.com.vn": {"cname": "forcesafesearch.google.com", "ip": "216.239.38.120"},
    "bing.com": {"cname": "strict.bing.com", "ip": "204.79.197.220"},
    "www.bing.com": {"cname": "strict.bing.com", "ip": "204.79.197.220"},
    "youtube.com": {"cname": "restrict.youtube.com", "ip": "216.239.38.120"},
    "www.youtube.com": {"cname": "restrict.youtube.com", "ip": "216.239.38.120"},
    "m.youtube.com": {"cname": "restrict.youtube.com", "ip": "216.239.38.120"},
    "duckduckgo.com": {"cname": "safe.duckduckgo.com", "ip": "52.142.124.215"},
}

# F3: Lược đồ loại sự kiện hợp lệ (chỉ siêu dữ liệu tối thiểu - NT2)
VALID_EVENT_TYPES: frozenset[str] = frozenset({
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
})

# F2: 6 nhóm phân loại tên miền bắt buộc
DOMAIN_CATEGORIES: tuple[str, ...] = (
    "education",         # Giáo dục
    "entertainment",     # Giải trí
    "social_media",      # Mạng xã hội
    "games",             # Trò chơi
    "age_inappropriate", # Không phù hợp lứa tuổi (chỉ dùng tên miền mô phỏng trung tính khi test)
    "uncategorized",     # Chưa phân loại
)

DOMAIN_CATEGORY_LABELS_VI: dict[str, str] = {
    "education": "Giáo dục & học liệu",
    "entertainment": "Giải trí phù hợp lứa tuổi",
    "social_media": "Mạng xã hội",
    "games": "Trò chơi trực tuyến",
    "age_inappropriate": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại",
}

# Hồ sơ quy tắc mặc định theo độ tuổi (khớp Prototype + F2 6-11 tuổi)
def make_default_schedule_matrix(start_slot: int = 12, end_slot: int = 42) -> list[str]:
    """Tạo ma trận 7x48 (độ phân giải 30 phút). Mặc định cho phép 06:00 (slot 12) -> 21:00 (slot 42)."""
    row = "".join("1" if start_slot <= i < end_slot else "0" for i in range(48))
    return [row for _ in range(7)]


AGE_PROFILES: dict[str, dict] = {
    "strict_6_8": {
        "label": "6-8 tuổi — Chặt chẽ",
        "weekday_quota_min": 60,
        "weekend_quota_min": 90,
        "entertainment_quota_min": 20,
        "games_quota_min": 0,
        "safesearch_enforced": True,
        "web_categories": {
            "education": "allow",
            "entertainment": "limit",
            "social_media": "block",
            "games": "block",
            "age_inappropriate": "block",
            "uncategorized": "block",
        },
        "schedule_matrix": make_default_schedule_matrix(14, 40),  # 07:00 - 20:00
    },
    "balanced_9_11": {
        "label": "9-11 tuổi — Cân bằng",
        "weekday_quota_min": 120,
        "weekend_quota_min": 150,
        "entertainment_quota_min": 60,
        "games_quota_min": 45,
        "safesearch_enforced": True,
        "web_categories": {
            "education": "allow",
            "entertainment": "limit",
            "social_media": "block",
            "games": "limit",
            "age_inappropriate": "block",
            "uncategorized": "limit",
        },
        "schedule_matrix": make_default_schedule_matrix(12, 42),  # 06:00 - 21:00
    },
    "relaxed_12_14": {
        "label": "12-14 tuổi — Nới giãn",
        "weekday_quota_min": 150,
        "weekend_quota_min": 210,
        "entertainment_quota_min": 90,
        "games_quota_min": 60,
        "safesearch_enforced": True,
        "web_categories": {
            "education": "allow",
            "entertainment": "allow",
            "social_media": "limit",
            "games": "limit",
            "age_inappropriate": "block",
            "uncategorized": "allow",
        },
        "schedule_matrix": make_default_schedule_matrix(12, 44),  # 06:00 - 22:00
    },
}

DATA_RETENTION_DAYS = 90
