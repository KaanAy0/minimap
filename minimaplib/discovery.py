import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess

from . import oui, ui
from .netutil import reverse_dns
from .scanner import REFUSED, run_parallel

SYSTEM = platform.system()
ALIVE_PORTS = (80, 443, 22, 445, 135, 139, 3389, 8080, 53, 21)


def ping(ip, timeout=1.0):
    if not shutil.which("ping"):
        return False, None
    ms = str(int(timeout * 1000))
    if SYSTEM == "Windows":
        cmd = ["ping", "-n", "1", "-w", ms, ip]
    elif SYSTEM == "Darwin":
        cmd = ["ping", "-c", "1", "-W", ms, ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout))), ip]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=timeout + 4)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    m = re.search(r"ttl[=:\s]+(\d+)", r.stdout, re.I)
    return (True, int(m.group(1))) if m else (False, None)


def tcp_alive(ip):
    for port in ALIVE_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.4)
            code = sock.connect_ex((ip, port))
        except OSError:
            continue
        finally:
            sock.close()
        if code == 0 or code in REFUSED:
            return f"tcp/{port}"
    return ""


def arp_table():
    table = {}
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                fields = line.split()
                if len(fields) >= 4 and fields[2] != "0x0" and fields[3] != "00:00:00:00:00:00":
                    table[fields[0]] = fields[3].lower()
    except OSError:
        pass
    if table:
        return table
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, errors="ignore", timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return table
    pattern = r"(\d+\.\d+\.\d+\.\d+)\D+?((?:[0-9a-fA-F]{1,2}[-:]){5}[0-9a-fA-F]{1,2})"
    for ip, mac in re.findall(pattern, out):
        parts = [p.zfill(2) for p in re.split(r"[-:]", mac)]
        mac = ":".join(parts).lower()
        if mac != "ff:ff:ff:ff:ff:ff" and not mac.startswith("01:00:5e"):
            table[ip] = mac
    return table


def os_from_ttl(ttl):
    if not ttl:
        return ""
    if ttl <= 64:
        return f"Linux/Android/macOS/iOS (TTL={ttl})"
    if ttl <= 128:
        return f"Windows (TTL={ttl})"
    return f"Ağ cihazı: router/switch (TTL={ttl})"


def guess_os(ttl, open_ports, texts):
    text = " ".join(texts).lower()
    if any(k in text for k in ("mikrotik", "routeros", "zyxel", "tp-link", "huawei", "cisco", "keenetic")):
        return "Ağ cihazı/modem (servis bilgisinden)"
    if any(k in text for k in ("microsoft", "windows", "iis")):
        return "Windows (servis bilgisinden)"
    for key, name in (("ubuntu", "Ubuntu Linux"), ("debian", "Debian Linux"), ("raspbian", "Raspberry Pi OS"),
                      ("centos", "CentOS Linux"), ("fedora", "Fedora Linux"), ("freebsd", "FreeBSD")):
        if key in text:
            return f"{name} (servis bilgisinden)"
    if set(open_ports) & {135, 139, 445, 3389, 5985} and (ttl is None or 64 < ttl <= 128):
        return "Windows (açık portlar" + (f" + TTL={ttl})" if ttl else ")")
    return os_from_ttl(ttl)


def _probe(ip):
    alive, ttl = ping(ip)
    method = "ping" if alive else tcp_alive(ip)
    if not method:
        return None
    return {"ip": ip, "hostname": reverse_dns(ip), "ttl": ttl, "method": method}


def sweep(targets, threads):
    ui.info(f"{len(targets)} adreste canlı cihaz aranıyor (ping + TCP)...")
    if not shutil.which("ping"):
        ui.warn("ping komutu bulunamadı, sadece TCP ile canlılık kontrol edilecek.")
    found, interrupted = run_parallel(_probe, list(targets), min(threads, 128), None, "adres")
    macs = arp_table()
    hosts = []
    for item in sorted(found, key=lambda h: ipaddress.ip_address(h["ip"])):
        mac = macs.get(item["ip"], "")
        hosts.append({
            "ip": item["ip"], "hostname": item["hostname"], "mac": mac,
            "vendor": oui.vendor(mac) if mac else "", "os": os_from_ttl(item["ttl"]),
            "ttl": item["ttl"], "method": item["method"], "ports": [], "summary": {},
        })
    return hosts, interrupted
