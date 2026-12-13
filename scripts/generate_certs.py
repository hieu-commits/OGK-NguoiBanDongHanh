"""Tao chung chi CA tu ky va chung chi TLS 1.2+ chuan RFC 5280 cho Python 3.13 / OpenSSL 3.x."""
from __future__ import annotations
import argparse, datetime, ipaddress, socket
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

def detect_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None

def generate_lab_certs(certs_dir: Path, extra_ips=None):
    certs_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_sub = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Lab CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "OGK-NguoiBanDongHanh-Lab-CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_sub).issuer_name(ca_sub).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_sub = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OGK Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    san = [x509.DNSName("localhost"), x509.DNSName("ogk-server.local"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.IPAddress(ipaddress.IPv6Address("::1"))]
    ips = set(extra_ips or [])
    lan = detect_lan_ip()
    if lan: ips.add(lan)
    for ip_s in ips:
        try: san.append(x509.IPAddress(ipaddress.ip_address(ip_s)))
        except ValueError: pass
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_sub).issuer_name(ca_cert.subject).public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    (certs_dir / "ca.key").write_bytes(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    (certs_dir / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (certs_dir / "server.key").write_bytes(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    (certs_dir / "server.crt").write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    pin = srv_cert.fingerprint(hashes.SHA256()).hex()
    (certs_dir / "server_pin.sha256").write_text(pin + "\n", encoding="utf-8")
    return {"pin_sha256": pin}

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--lan-ip", action="append", default=[])
    p.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "certs"))
    a = p.parse_args()
    info = generate_lab_certs(Path(a.out), a.lan_ip)
    print("[OK] Da tao chung chi TLS 1.2+ tai:", a.out)
    print("     Server Certificate SHA-256 Pin:", info["pin_sha256"])
