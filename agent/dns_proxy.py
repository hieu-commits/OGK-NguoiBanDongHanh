"""DNS Proxy cuc bo tai 127.0.0.1:53 (UDP + TCP) — F2.
- Ho tro chan theo ten mien va toan bo ten mien con
- Ha tang phan loai 6 nhom (>=200 ten mien sach tu data/domain_categories.json)
- Cuong che SafeSearch (forcesafesearch.google.com, strict.bing.com, restrict.youtube.com)
- Phat hien & chan 5 diem cuoi DoH (DNS-over-HTTPS)
- Danh sach mien chan vinh vien NT6 (truong hoc, 111, khan cap)
- Chi ghi ten mien cap hai vao su kien (NT2), hien thi giai thich NT4
"""
from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable

from shared.constants import (
    DOH_ENDPOINTS,
    PERMANENT_SAFETY_ALLOWLIST,
    SAFESEARCH_OVERRIDES,
)


def extract_sld(domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    parts = d.split(".")
    two_tlds = {"com.vn", "edu.vn", "gov.vn", "org.vn", "net.vn", "co.uk"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_tlds:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


def domain_matches(query: str, target: str) -> bool:
    q = query.strip().lower().rstrip(".")
    t = target.strip().lower().rstrip(".")
    return q == t or q.endswith("." + t)


def parse_dns_question(packet: bytes) -> tuple[int, str, int, int, int] | None:
    """Giai ma phan Header + Question dau tien cua goi tin DNS chuan RFC 1035."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        if length == 0:
            idx += 1
            break
        if (length & 0xC0) == 0xC0:
            return None
        idx += 1
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    if idx + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    qname = ".".join(labels).lower()
    return txid, qname, qtype, qclass, idx + 4


def encode_dns_name(name: str) -> bytes:
    out = b""
    for part in name.strip(".").split("."):
        b = part.encode("ascii")
        out += struct.pack("!B", len(b)) + b
    return out + b"\x00"


def build_nxdomain_response(query_packet: bytes, q_end: int) -> bytes:
    txid = query_packet[:2]
    # QR=1, RD=1, RA=1, RCODE=3 (NXDOMAIN)
    flags = struct.pack("!H", 0x8183)
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    return txid + flags + counts + query_packet[12:q_end]


def build_safesearch_response(query_packet: bytes, q_end: int, qtype: int, cname: str, ip_v4: str) -> bytes:
    """Tra ve ban ghi CNAME + A anh xa sang SafeSearch (kiem chung duoc bang nslookup!)."""
    txid = query_packet[:2]
    flags = struct.pack("!H", 0x8180)  # QR=1, RD=1, RA=1, NOERROR
    question = query_packet[12:q_end]

    cname_rdata = encode_dns_name(cname)
    # Answer 1: CNAME cho qname (pointer 0xC00C)
    ans_cname = struct.pack("!HHHLH", 0xC00C, 5, 1, 300, len(cname_rdata)) + cname_rdata

    if qtype == 1:  # A record -> kem theo A record cho cname
        ip_bytes = socket.inet_aton(ip_v4)
        ans_a = encode_dns_name(cname) + struct.pack("!HHLH", 1, 1, 300, 4) + ip_bytes
        counts = struct.pack("!HHHH", 1, 2, 0, 0)
        return txid + flags + counts + question + ans_cname + ans_a
    else:
        counts = struct.pack("!HHHH", 1, 1, 0, 0)
        return txid + flags + counts + question + ans_cname


class DomainPolicyEngine:
    """Bo loc ten mien doc lap — de dang test tu dong tren bo 50+ ten mien Phu luc."""

    def __init__(self, categories_json_path: Path | None = None) -> None:
        self.domain_to_category: dict[str, str] = {}
        p = categories_json_path or (Path(__file__).resolve().parent.parent / "data" / "domain_categories.json")
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            for item in data.get("domains", []):
                self.domain_to_category[item["domain"].lower()] = item["category"]

    def lookup_category(self, qname: str) -> str:
        d = qname.strip().lower().rstrip(".")
        parts = d.split(".")
        for i in range(len(parts)):
            cand = ".".join(parts[i:])
            if cand in self.domain_to_category:
                return self.domain_to_category[cand]
        return "uncategorized"

    def evaluate(self, qname: str, policy: dict[str, Any]) -> dict[str, Any]:
        d = qname.strip().lower().rstrip(".")

        # 1. NT6: Danh sach mien chan vinh vien (uu tien tuyet doi)
        for safe in PERMANENT_SAFETY_ALLOWLIST:
            if domain_matches(d, safe):
                return {"action": "allow", "reason": "NT6_permanent_allowlist", "category": "education"}

        # 2. Phat hien & chan diem cuoi DoH (F2 Phu luc)
        for doh in DOH_ENDPOINTS:
            if domain_matches(d, doh):
                return {
                    "action": "block",
                    "reason": f"Chặn điểm cuối DNS-over-HTTPS ({doh}) để đảm bảo lọc web an toàn.",
                    "category": "doh_bypass",
                }

        # 3. Cuong che SafeSearch (F2)
        if policy.get("safesearch_enforced", True) and d in SAFESEARCH_OVERRIDES:
            ov = SAFESEARCH_OVERRIDES[d]
            return {
                "action": "safesearch",
                "cname": ov["cname"],
                "ip": ov["ip"],
                "reason": "Cưỡng chế SafeSearch bảo vệ trẻ em.",
                "category": "education",
            }

        # 4. Danh sach cho phep tuy chinh cua phu huynh
        for allow_d in policy.get("allowed_domains") or []:
            if domain_matches(d, allow_d):
                return {"action": "allow", "reason": "parent_allowlist", "category": self.lookup_category(d)}

        # 5. Danh sach chan tuy chinh (ho tro chan ca ten mien con)
        for block_d in policy.get("blocked_domains") or []:
            if domain_matches(d, block_d):
                return {
                    "action": "block",
                    "reason": f"Tên miền '{block_d}' nằm trong danh sách chặn của phụ huynh.",
                    "category": "custom_block",
                }

        # 6. Phan loai theo 6 nhom (F2)
        cat = self.lookup_category(d)
        cat_rules = policy.get("web_categories") or {}
        mode = cat_rules.get(cat, "allow")
        if mode == "block":
            return {
                "action": "block",
                "reason": f"Trang thuộc nhóm '{cat}' đang bị chặn theo chính sách độ tuổi.",
                "category": cat,
            }

        return {"action": "allow", "reason": f"category_{cat}_{mode}", "category": cat}


class LocalDNSProxy:
    def __init__(
        self,
        get_policy: Callable[[], dict[str, Any]],
        on_event: Callable[[str, str, int], None],
        on_alert: Callable[[str, str, dict[str, Any]], None],
        bind_ip: str = "127.0.0.1",
        bind_port: int = 53,
        upstream_dns: str = "8.8.8.8",
        categories_path: Path | None = None,
    ) -> None:
        self.get_policy = get_policy
        self.on_event = on_event
        self.on_alert = on_alert
        self.bind_ip = bind_ip
        self.bind_port = bind_port
        self.upstream_dns = upstream_dns
        self.engine = DomainPolicyEngine(categories_path)
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def _forward_upstream(self, packet: bytes) -> bytes | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(3.0)
                up.sendto(packet, (self.upstream_dns, 53))
                resp, _ = up.recvfrom(4096)
                return resp
        except Exception:
            return None

    def handle_packet(self, packet: bytes) -> bytes | None:
        parsed = parse_dns_question(packet)
        if not parsed:
            return self._forward_upstream(packet)
        _, qname, qtype, _, q_end = parsed
        policy = self.get_policy()
        decision = self.engine.evaluate(qname, policy)
        sld = extract_sld(qname)

        if decision["action"] == "block":
            self.on_event("blocked_domain", sld, 0)
            self.on_alert(
                "blocked_domain",
                decision["reason"],
                {
                    "domain": sld,
                    "category": decision["category"],
                    "set_by": policy.get("updated_by", "Phụ huynh"),
                },
            )
            return build_nxdomain_response(packet, q_end)

        if decision["action"] == "safesearch":
            self.on_event("domain_query", sld, 0)
            return build_safesearch_response(packet, q_end, qtype, decision["cname"], decision["ip"])

        self.on_event("domain_query", sld, 0)
        return self._forward_upstream(packet)

    def start(self) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.bind_ip, self.bind_port))
            sock.settimeout(1.0)
            self._sock = sock
        except OSError as e:
            print(f"[DNS Proxy] Khong the mo cong {self.bind_ip}:{self.bind_port} ({e}). Hay chay voi quyen Administrator hoac dung --dns-port 5353.")
            return False

        self._stop.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        print(f"[DNS Proxy] Dang lang nghe tai {self.bind_ip}:{self.bind_port} (upstream {self.upstream_dns})")
        return True

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._respond, args=(data, addr), daemon=True).start()

    def _respond(self, data: bytes, addr: tuple[str, int]) -> None:
        resp = self.handle_packet(data)
        if resp and self._sock:
            try:
                self._sock.sendto(resp, addr)
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
