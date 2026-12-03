import ipaddress
import re
import socket

from .errors import InputError

MAX_TARGETS = 65536


def clean_text(text, limit=70):
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())[:limit]


def parse_ports(spec):
    from .data import TOP_PORTS, UDP_PORTS
    spec = (spec or "").strip().lower()
    if not spec:
        raise InputError("Port bilgisi boş olamaz (örn: 22,80,443 | 1-1024 | -)")
    if spec in ("-", "all", "hepsi", "tum", "tüm"):
        return list(range(1, 65536))
    if spec == "top":
        return list(TOP_PORTS)
    if spec == "udp":
        return list(UDP_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                low, high = part.split("-", 1)
                low, high = int(low or 1), int(high or 65535)
                if low > high:
                    low, high = high, low
                ports.update(range(low, high + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise InputError(f"'{part}' geçerli bir port değil (sadece sayı, virgül ve tire kullan)")
    if not ports:
        raise InputError("Hiç port seçilmedi")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise InputError(f"Portlar 1-65535 arasında olmalı (hatalı: {min(bad)})")
    return sorted(ports)


def parse_targets(spec):
    spec = (spec or "").strip()
    if not spec:
        raise InputError("Hedef boş olamaz")
    m = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", spec)
    if m:
        low, high = int(m.group(2)), int(m.group(3))
        if low > high:
            low, high = high, low
        if high > 255:
            raise InputError("Aralığın son sayısı 255'ten büyük olamaz")
        ips = [f"{m.group(1)}{i}" for i in range(low, high + 1)]
        try:
            ipaddress.IPv4Address(ips[0])
        except ValueError:
            raise InputError(f"'{spec}' geçerli bir IP aralığı değil")
        return ips
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version != 4:
            raise InputError("Şimdilik sadece IPv4 destekleniyor")
        if net.num_addresses > MAX_TARGETS:
            raise InputError("En fazla /16 büyüklüğünde ağ taranabilir")
        if net.num_addresses == 1:
            return [str(net.network_address)]
        return [str(h) for h in net.hosts()]
    if re.fullmatch(r"[\d./\-]+", spec):
        raise InputError(f"'{spec}' geçerli bir IP ya da ağ adresi değil (örn: 192.168.1.1, 192.168.1.0/24)")
    try:
        return [socket.gethostbyname(spec)]
    except (socket.gaierror, UnicodeError):
        raise InputError(f"'{spec}' çözümlenemedi (adres yanlış ya da DNS/internet sorunu olabilir)")


def is_private(ip):
    addr = ipaddress.ip_address(ip)
    return addr.is_private or addr.is_loopback or addr.is_link_local


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""
