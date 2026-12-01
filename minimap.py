#!/usr/bin/env python3
r"""
 MiniMap - menulu ag tarama araci

 Calistirmak icin:  python minimap.py
 Gereken tek sey Python 3.8+. Ek kutuphane gerekmez.

 UYARI: Sadece kendi cihazlarınızda deneyiniz başkasında denemeyin. Akıllı olun çocuklar başınız sonra ağrımasın...
"""

import html as htmlmod
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
import webbrowser

IS_WIN = platform.system() == "Windows"
if IS_WIN:
    os.system("")


class C:
    R = "\033[91m"
    G = "\033[92m"
    Y = "\033[93m"
    B = "\033[94m"
    M = "\033[95m"
    CY = "\033[96m"
    W = "\033[97m"
    D = "\033[90m"
    BOLD = "\033[1m"
    X = "\033[0m"


def ok(msg):    print(f"{C.G}[+]{C.X} {msg}")
def info(msg):  print(f"{C.CY}[*]{C.X} {msg}")
def warn(msg):  print(f"{C.Y}[!]{C.X} {msg}")
def err(msg):   print(f"{C.R}[-]{C.X} {msg}")


SETTINGS = {
    "threads": 300,
    "timeout": 0.8,
    "udp_timeout": 2.0,
    "show_closed": False,
}

STATE = {
    "last_target": "",
    "last_scan": None,
}

REPORT_DIR = os.path.join(os.path.expanduser("~"), "minimap_raporlar")


TOP_PORTS = sorted(set([
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 5985, 6000, 6001,
    6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090,
    9100, 9200, 9999, 10000, 27017, 32768, 49152, 49153, 49154, 49155,
    49156, 49157,
]))

UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1900,
             4500, 5353]

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 81: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmptrap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 500: "isakmp", 514: "syslog",
    515: "printer", 520: "rip", 548: "afp", 554: "rtsp", 587: "submission",
    631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1900: "upnp",
    2049: "nfs", 3000: "http-alt", 3128: "squid", 3306: "mysql",
    3389: "rdp", 4500: "ipsec-nat", 5000: "http-alt", 5060: "sip",
    5353: "mdns", 5357: "wsdapi", 5432: "postgresql", 5900: "vnc",
    5985: "winrm", 6379: "redis", 7070: "http-alt", 8000: "http-alt",
    8008: "http-alt", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9100: "jetdirect", 9200: "elasticsearch", 10000: "webmin",
    27017: "mongodb",
}

RISK_NOTES = {
    21:    ("ORTA",   "FTP sifresiz calisir, sifreler acik gider. SFTP/FTPS kullan."),
    23:    ("YUKSEK", "Telnet tamamen sifresiz. Kapat, yerine SSH kullan."),
    25:    ("DUSUK",  "SMTP acik. Open relay olmadigindan emin ol."),
    80:    ("DUSUK",  "Sifresiz HTTP. Mumkunse HTTPS'e yonlendir."),
    135:   ("ORTA",   "Windows RPC. Internete acik olmamali."),
    139:   ("ORTA",   "NetBIOS. Yerel ag disina acik olmamali."),
    445:   ("YUKSEK", "SMB internete acik olmamali (WannaCry bu porttan yayildi)."),
    1433:  ("YUKSEK", "MSSQL veritabani disari acik olmamali."),
    1900:  ("ORTA",   "UPnP. Modemde kapatmak daha guvenli."),
    3306:  ("YUKSEK", "MySQL veritabani disari acik olmamali."),
    3389:  ("YUKSEK", "RDP acik. Brute-force hedefi olur, VPN arkasina al."),
    5432:  ("YUKSEK", "PostgreSQL disari acik olmamali."),
    5900:  ("ORTA",   "VNC. Guclu sifre kullan, mumkunse tunel uzerinden baglan."),
    5985:  ("ORTA",   "WinRM uzaktan yonetim portu."),
    6379:  ("YUKSEK", "Redis genelde sifresiz gelir. Disari kesinlikle acma."),
    9200:  ("YUKSEK", "Elasticsearch genelde sifresiz gelir. Disari acma."),
    27017: ("YUKSEK", "MongoDB disari acik olmamali."),
    22:    ("BILGI",  "SSH. Sifre yerine anahtar ile girisi tercih et."),
    161:   ("ORTA",   "SNMP. 'public' gibi varsayilan community adini degistir."),
    69:    ("ORTA",   "TFTP sifresiz ve kimlik dogrulamasiz."),
}

HTTP_PORTS = {80, 81, 591, 3000, 5000, 7070, 8000, 8008, 8080, 8081, 8888,
              9000, 9090, 10000}
HTTPS_PORTS = {443, 8443}
TLS_PORTS = HTTPS_PORTS | {465, 636, 990, 993, 995}

REFUSED_CODES = {111, 10061}


def service_name(port, proto="tcp"):
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "bilinmiyor"


def parse_ports(spec):
    spec = spec.strip().lower()
    if spec in ("-", "all", "hepsi", "tum"):
        return list(range(1, 65536))
    ports = set()
    try:
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                a, b = int(a or 1), int(b or 65535)
                if a > b:
                    a, b = b, a
                ports.update(range(a, b + 1))
            else:
                ports.add(int(part))
    except ValueError:
        raise ValueError("sadece sayi, virgul ve tire kullan (orn: 22,80,1000-2000)")
    if not ports or any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("Portlar 1-65535 arasinda olmali")
    return sorted(ports)


def parse_targets(spec):
    spec = spec.strip()
    try:
        net = ipaddress.ip_network(spec, strict=False)
        if net.version != 4:
            raise ValueError("Sadece IPv4 destekleniyor")
        if net.num_addresses == 1:
            return [str(net.network_address)]
        if net.num_addresses > 65536:
            raise ValueError("En fazla /16 buyuklugunde ag taranabilir")
        return [str(h) for h in net.hosts()]
    except ValueError as e:
        if "/" in spec:
            raise ValueError(str(e))
    try:
        return [socket.gethostbyname(spec)]
    except socket.gaierror:
        raise ValueError(f"'{spec}' cozumlenemedi (adres yanlis olabilir)")


def clear():
    os.system("cls" if IS_WIN else "clear")


def pause():
    try:
        input(f"\n{C.D}Menuye donmek icin Enter'a bas...{C.X}")
    except (KeyboardInterrupt, EOFError):
        pass


def ask(prompt, default=None):
    hint = f" {C.D}[{default}]{C.X}" if default not in (None, "") else ""
    val = input(f"{C.CY}?{C.X} {prompt}{hint}: ").strip()
    return val if val else (default if default is not None else "")


def ask_target(allow_network=True):
    example = "192.168.1.1, site.com veya 192.168.1.0/24" if allow_network else "192.168.1.1 veya site.com"
    while True:
        t = ask(f"Hedef ({example})", STATE["last_target"] or None)
        if not t:
            warn("Hedef bos olamaz.")
            continue
        try:
            targets = parse_targets(t)
        except ValueError as e:
            err(str(e))
            continue
        if not allow_network and len(targets) > 1:
            err("Bu ozellik tek bir hedef ister, ag araligi degil.")
            continue
        STATE["last_target"] = t
        return t, targets


def progress(done, total, label=""):
    width = 30
    pct = done / total if total else 1
    filled = int(width * pct)
    bar = f"{C.G}{'█' * filled}{C.D}{'░' * (width - filled)}{C.X}"
    sys.stdout.write(f"\r  {bar} {pct * 100:5.1f}%  {done}/{total} {label}   ")
    sys.stdout.flush()


def run_parallel(func, items, threads, label=""):
    results, total, done = [], len(items), 0
    step = max(1, total // 300)
    pool = ThreadPoolExecutor(max_workers=max(1, min(threads, total)))
    futures = [pool.submit(func, it) for it in items]
    try:
        for fut in as_completed(futures):
            results.append(fut.result())
            done += 1
            if done % step == 0 or done == total:
                progress(done, total, label)
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        print()
        warn("Durduruldu. O ana kadar bulunanlar gosteriliyor.")
        return results, True
    pool.shutdown(wait=True)
    print()
    return results, False


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def ping_host(ip):
    cmd = ["ping", "-n", "1", "-w", "1000", ip] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    m = re.search(r"ttl[=:\s]+(\d+)", r.stdout, re.I)
    if m:
        return True, int(m.group(1))
    return False, None


def os_from_ttl(ttl):
    if not ttl:
        return "Bilinmiyor"
    if ttl <= 64:
        return f"Linux / Android / macOS / iOS (TTL={ttl})"
    if ttl <= 128:
        return f"Windows (TTL={ttl})"
    return f"Ag cihazi: router/switch (TTL={ttl})"


def os_guess(ttl, open_ports, infos):
    text = " ".join(infos).lower()
    if any(k in text for k in ("mikrotik", "routeros", "zyxel", "tp-link", "huawei", "cisco", "fritz", "keenetic")):
        return "Ag cihazi / modem (servis bilgisinden)"
    if any(k in text for k in ("microsoft", "windows", "iis")):
        return "Windows (servis bilgisinden)"
    for k, name in (("ubuntu", "Ubuntu Linux"), ("debian", "Debian Linux"), ("raspbian", "Raspberry Pi"),
                    ("centos", "CentOS Linux"), ("fedora", "Fedora Linux"), ("freebsd", "FreeBSD")):
        if k in text:
            return f"{name} (servis bilgisinden)"
    if set(open_ports) & {135, 139, 445, 3389, 5985} and (ttl is None or 64 < ttl <= 128):
        return f"Windows (acik portlar{f' + TTL={ttl}' if ttl else ''})"
    return os_from_ttl(ttl)


def arp_table():
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             errors="ignore", timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    table = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", out):
        mac = m.group(2).replace("-", ":").lower()
        if mac not in ("ff:ff:ff:ff:ff:ff",):
            table[m.group(1)] = mac
    return table


def scan_tcp_port(ip, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            code = s.connect_ex((ip, port))
        except OSError:
            return port, "filtered"
    if code == 0:
        return port, "open"
    if code in REFUSED_CODES:
        return port, "closed"
    return port, "filtered"


def clean(text, limit=70):
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())[:limit]


def http_probe(sock, ip):
    sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: MiniMap\r\n\r\n".encode())
    data = b""
    try:
        while len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    text = data.decode(errors="ignore")
    if not text:
        return ""
    parts = []
    status = text.splitlines()[0] if text.startswith("HTTP/") else ""
    server = re.search(r"^server:\s*(.+)$", text, re.I | re.M)
    powered = re.search(r"^x-powered-by:\s*(.+)$", text, re.I | re.M)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if server:
        parts.append(clean(server.group(1), 40))
    if powered:
        parts.append(clean(powered.group(1), 25))
    if title and clean(title.group(1)):
        parts.append("Baslik: " + clean(htmlmod.unescape(title.group(1)), 40))
    if not parts and status:
        parts.append(clean(status))
    return " | ".join(parts)


def read_banner(sock):
    try:
        data = sock.recv(1024)
    except OSError:
        return ""
    return clean(data.decode(errors="ignore").splitlines()[0]) if data.strip() else ""


def refine_service(service, banner):
    b = banner.lower()
    for key, name in (("ssh-", "ssh"), ("ftp", "ftp"), ("smtp", "smtp"), ("esmtp", "smtp"),
                      ("imap", "imap"), ("pop3", "pop3"), ("mysql", "mysql"), ("redis", "redis"),
                      ("rfb ", "vnc"), ("baslik:", "http"), ("http/", "http"), ("nginx", "http"),
                      ("apache", "http"), ("iis", "http")):
        if key in b:
            if name == "http" and b.startswith("[tls"):
                name = "https"
            return service if service.startswith(name) else name
    return service


def detect_service(ip, port, timeout):
    t = max(timeout, 2.0)
    try:
        raw = socket.create_connection((ip, port), timeout=t)
    except OSError:
        return ""
    sock, tls_ver = raw, ""
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(raw)
                tls_ver = sock.version() or "TLS"
            except (ssl.SSLError, OSError):
                return "TLS baglantisi kurulamadi"
        if port in HTTP_PORTS or port in HTTPS_PORTS:
            result = http_probe(sock, ip)
        else:
            result = read_banner(sock)
            if not result:
                try:
                    result = http_probe(sock, ip)
                except OSError:
                    result = ""
        return f"[{tls_ver}] {result}".strip() if tls_ver else result
    except OSError:
        return ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


DNS_QUERY = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
UDP_PAYLOADS = {
    53: DNS_QUERY,
    5353: DNS_QUERY,
    123: b"\x1b" + b"\x00" * 47,
    137: (b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20"
          b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),
    161: bytes.fromhex("302602010004067075626c6963a0190201010201000201003"
                       "00e300c06082b060102010101000500"),
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
           b"MAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n"),
}


def scan_udp_port(ip, port, timeout):
    payload = UDP_PAYLOADS.get(port, b"\x00")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            s.send(payload)
            data = s.recv(2048)
            preview = clean(data.decode(errors="ignore"), 50) if data else ""
            return port, "open", preview
        except socket.timeout:
            return port, "open|filtered", ""
        except (ConnectionResetError, ConnectionRefusedError):
            return port, "closed", ""
        except OSError:
            return port, "filtered", ""


def probe_host(ip):
    alive, ttl = ping_host(ip)
    method = "ping" if alive else ""
    if not alive:
        for p in (80, 443, 22, 445, 135, 3389, 8080, 53):
            try:
                with socket.socket() as s:
                    s.settimeout(0.4)
                    code = s.connect_ex((ip, p))
                if code == 0 or code in REFUSED_CODES:
                    alive, method = True, f"tcp/{p}"
                    break
            except OSError:
                pass
    host = get_hostname(ip) if alive else ""
    return {"ip": ip, "alive": alive, "ttl": ttl, "method": method, "hostname": host}


def discover(targets):
    info(f"{len(targets)} adreste canli cihaz araniyor (ping + TCP)...")
    results, _ = run_parallel(probe_host, targets, min(SETTINGS["threads"], 128), "adres")
    alive = [r for r in results if r["alive"]]
    macs = arp_table()
    for h in alive:
        h["mac"] = macs.get(h["ip"], "")
    alive.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    return alive


STATE_COLOR = {"open": C.G, "closed": C.R, "filtered": C.Y, "open|filtered": C.Y}
RISK_COLOR = {"YUKSEK": C.R, "ORTA": C.Y, "DUSUK": C.CY, "BILGI": C.D}


def print_host(h, proto="tcp"):
    title = f"{h['hostname']} ({h['ip']})" if h.get("hostname") else h["ip"]
    print(f"\n{C.BOLD}{C.W}━━━ {title} {'━' * max(3, 50 - len(title))}{C.X}")
    if h.get("mac"):
        print(f"  MAC adresi : {h['mac']}")
    if h.get("os"):
        print(f"  Isletim sis: {C.M}{h['os']}{C.X}")

    ports = h["ports"]
    shown = ports if SETTINGS["show_closed"] else [p for p in ports if p["state"] == "open"]
    hidden = len(ports) - len(shown)
    if hidden:
        print(f"  {C.D}Gosterilmeyen: {hidden} kapali/filtreli port{C.X}")
    if not shown:
        print(f"  {C.Y}Acik {proto.upper()} port bulunamadi.{C.X}")
        return

    print(f"\n  {C.BOLD}{'PORT':<12}{'DURUM':<15}{'SERVIS':<16}BILGI{C.X}")
    for p in shown:
        col = STATE_COLOR.get(p["state"], "")
        print(f"  {str(p['port']) + '/' + proto:<12}{col}{p['state']:<15}{C.X}"
              f"{p['service']:<16}{C.D}{p.get('info', '')}{C.X}")

    notes = [(p["port"], *RISK_NOTES[p["port"]]) for p in shown
             if p["state"] == "open" and p["port"] in RISK_NOTES]
    if notes:
        print(f"\n  {C.BOLD}Guvenlik notlari:{C.X}")
        for port, level, note in notes:
            print(f"   {RISK_COLOR[level]}[{level}]{C.X} {port}: {note}")


def save_scan(kind, target, hosts, elapsed, proto="tcp"):
    STATE["last_scan"] = {
        "tur": kind, "hedef": target, "protokol": proto,
        "tarih": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sure_sn": round(elapsed, 2), "hostlar": hosts,
    }


def tcp_scan_flow(kind, target, targets, ports, detect):
    start = time.perf_counter()
    if len(targets) > 1:
        alive = discover(targets)
        if not alive:
            warn("Canli cihaz bulunamadi.")
            return
        ok(f"{len(alive)} canli cihaz bulundu, portlari taraniyor...")
        hosts = alive
    else:
        hosts = [{"ip": targets[0], "hostname": get_hostname(targets[0]), "ttl": None}]

    stopped = False
    for h in hosts:
        ip = h["ip"]
        info(f"{ip} uzerinde {len(ports)} TCP port taraniyor...")
        res, stopped = run_parallel(lambda p: scan_tcp_port(ip, p, SETTINGS["timeout"]),
                                    ports, SETTINGS["threads"], "port")
        h["ports"] = [{"port": p, "state": st, "service": service_name(p), "info": ""}
                      for p, st in sorted(res)]
        open_ports = [p for p in h["ports"] if p["state"] == "open"]

        if detect and open_ports and not stopped:
            info(f"{len(open_ports)} acik portta servis tespiti yapiliyor...")
            infos, _ = run_parallel(lambda p: (p["port"], detect_service(ip, p["port"], SETTINGS["timeout"])),
                                    open_ports, 20, "servis")
            found = dict(infos)
            for p in open_ports:
                p["info"] = found.get(p["port"], "")
                p["service"] = refine_service(p["service"], p["info"])
        if detect:
            if h.get("ttl") is None:
                _, h["ttl"] = ping_host(ip)
            h["os"] = os_guess(h["ttl"], [p["port"] for p in open_ports],
                               [p["info"] for p in open_ports])
        print_host(h)
        if stopped:
            break

    elapsed = time.perf_counter() - start
    save_scan(kind, target, hosts, elapsed)
    print(f"\n{C.G}Tamamlandi:{C.X} {len(hosts)} cihaz, {elapsed:.1f} saniye.")
    print(f"{C.D}Raporu kaydetmek icin menuden [9]'u secebilirsin.{C.X}")


def menu_quick():
    target, targets = ask_target()
    tcp_scan_flow("Hizli tarama", target, targets, TOP_PORTS, detect=False)


def menu_custom():
    target, targets = ask_target()
    while True:
        spec = ask("Portlar (orn: 22,80,443 | 1-1024 | - hepsi)", "1-1024")
        try:
            ports = parse_ports(spec)
            break
        except ValueError as e:
            err(f"Gecersiz port: {e}")
    detect = ask("Servis tespiti de yapilsin mi? (e/h)", "e").lower().startswith("e")
    tcp_scan_flow("Ozel port taramasi", target, targets, ports, detect)


def menu_full():
    target, targets = ask_target(allow_network=False)
    est = 65535 / SETTINGS["threads"] * SETTINGS["timeout"]
    warn(f"65535 port taranacak. Tahmini sure en fazla ~{est / 60:.0f} dakika. Ctrl+C ile durdurabilirsin.")
    tcp_scan_flow("Tam tarama", target, targets, list(range(1, 65536)), detect=True)


def menu_detailed():
    target, targets = ask_target()
    tcp_scan_flow("Detayli tarama", target, targets, TOP_PORTS, detect=True)


def menu_discover():
    local = get_local_ip()
    default = str(ipaddress.ip_network(f"{local}/24", strict=False)) if local != "127.0.0.1" else ""
    info(f"Senin IP adresin: {local}")
    while True:
        t = ask("Taranacak ag", default or None)
        if not t:
            warn("Ag adresi bos olamaz (orn: 192.168.1.0/24).")
            continue
        try:
            targets = parse_targets(t)
            break
        except ValueError as e:
            err(str(e))
    start = time.perf_counter()
    alive = discover(targets)
    elapsed = time.perf_counter() - start
    if not alive:
        warn("Canli cihaz bulunamadi.")
        return
    print(f"\n  {C.BOLD}{'IP':<17}{'MAC':<20}{'TAHMINI SISTEM':<32}{'AD':<25}{C.X}")
    for h in alive:
        me = f" {C.G}(sen){C.X}" if h["ip"] == local else ""
        print(f"  {h['ip']:<17}{h.get('mac') or '-':<20}{os_from_ttl(h['ttl'])[:30]:<32}"
              f"{(h['hostname'] or '-')[:24]}{me}")
    ok(f"{len(alive)} cihaz bulundu ({elapsed:.1f} sn).")
    for h in alive:
        h["os"] = os_from_ttl(h["ttl"])
        h["ports"] = []
    save_scan("Ag kesfi", t, alive, elapsed)


def menu_udp():
    target, targets = ask_target(allow_network=False)
    ip = targets[0]
    spec = ask("UDP portlari", ",".join(map(str, UDP_PORTS)))
    try:
        ports = parse_ports(spec)
    except ValueError as e:
        err(str(e))
        return
    info("UDP taramasi yavastir ve kesin degildir: cevap gelmezse 'open|filtered' denir.")
    start = time.perf_counter()
    res, _ = run_parallel(lambda p: scan_udp_port(ip, p, SETTINGS["udp_timeout"]),
                          ports, min(SETTINGS["threads"], 50), "port")
    h = {"ip": ip, "hostname": get_hostname(ip),
         "ports": [{"port": p, "state": st, "service": service_name(p, "udp"), "info": i}
                   for p, st, i in sorted(res)]}
    old = SETTINGS["show_closed"]
    if not any(p["state"] == "open" for p in h["ports"]):
        SETTINGS["show_closed"] = True
    print_host(h, "udp")
    SETTINGS["show_closed"] = old
    elapsed = time.perf_counter() - start
    save_scan("UDP taramasi", target, [h], elapsed, "udp")
    print(f"\n{C.G}Tamamlandi:{C.X} {elapsed:.1f} saniye.")


def menu_traceroute():
    target, targets = ask_target(allow_network=False)
    cmd = ["tracert", "-d", "-w", "1000", targets[0]] if IS_WIN else ["traceroute", "-n", targets[0]]
    info(f"{target} adresine giden yol izleniyor (Ctrl+C ile durdur)...\n")
    try:
        subprocess.run(cmd)
    except FileNotFoundError:
        err(f"'{cmd[0]}' komutu bu sistemde bulunamadi.")
    except KeyboardInterrupt:
        print()
        warn("Durduruldu.")


def menu_netinfo():
    local = get_local_ip()
    print(f"\n  {C.BOLD}Bilgisayar adi :{C.X} {socket.gethostname()}")
    print(f"  {C.BOLD}Yerel IP       :{C.X} {local}")
    if local != "127.0.0.1":
        print(f"  {C.BOLD}Muhtemel agin  :{C.X} {ipaddress.ip_network(f'{local}/24', strict=False)}")
    print(f"  {C.BOLD}Isletim sistemi:{C.X} {platform.system()} {platform.release()}")
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=4) as r:
            print(f"  {C.BOLD}Dis (public) IP:{C.X} {r.read().decode().strip()}")
    except Exception:
        print(f"  {C.BOLD}Dis (public) IP:{C.X} {C.D}alinamadi (internet yok olabilir){C.X}")
    print(f"\n{C.D}  Ipucu: 'Muhtemel agin' adresini [4] Ag kesfi'nde kullanabilirsin.{C.X}")


def report_txt(scan):
    lines = [f"MiniMap Raporu - {scan['tur']}", f"Hedef: {scan['hedef']}",
             f"Tarih: {scan['tarih']}   Sure: {scan['sure_sn']} sn", "=" * 60]
    for h in scan["hostlar"]:
        lines.append(f"\nHost: {h['ip']} {('(' + h['hostname'] + ')') if h.get('hostname') else ''}")
        if h.get("mac"):
            lines.append(f"MAC: {h['mac']}")
        if h.get("os"):
            lines.append(f"Isletim sistemi tahmini: {h['os']}")
        for p in h.get("ports", []):
            if p["state"] == "open" or SETTINGS["show_closed"]:
                lines.append(f"  {p['port']}/{scan['protokol']:<6}{p['state']:<15}{p['service']:<16}{p.get('info', '')}")
                if p["state"] == "open" and p["port"] in RISK_NOTES:
                    lvl, note = RISK_NOTES[p["port"]]
                    lines.append(f"      [{lvl}] {note}")
    return "\n".join(lines) + "\n"


def report_html(scan):
    e = htmlmod.escape
    rows = []
    for h in scan["hostlar"]:
        open_ports = [p for p in h.get("ports", []) if p["state"] == "open"]
        port_rows = "".join(
            f"<tr><td>{p['port']}/{scan['protokol']}</td><td class='open'>{p['state']}</td>"
            f"<td>{e(p['service'])}</td><td>{e(p.get('info', ''))}</td>"
            f"<td>{('<span class=r' + RISK_NOTES[p['port']][0] + '>' + RISK_NOTES[p['port']][0] + '</span> ' + e(RISK_NOTES[p['port']][1])) if p['port'] in RISK_NOTES else ''}</td></tr>"
            for p in open_ports)
        table = (f"<table><tr><th>Port</th><th>Durum</th><th>Servis</th><th>Bilgi</th><th>Guvenlik</th></tr>{port_rows}</table>"
                 if open_ports else "<p class='muted'>Acik port yok veya taranmadi.</p>")
        meta = " · ".join(x for x in [h.get("hostname"), h.get("mac") and "MAC " + h["mac"], h.get("os")] if x)
        rows.append(f"<section><h2>{e(h['ip'])}</h2><p class='muted'>{e(meta)}</p>{table}</section>")
    return f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>MiniMap Raporu</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;background:#0f1115;color:#e6e6e6;margin:0;padding:24px}}
h1{{margin:0 0 4px}} h2{{margin:0 0 4px;font-family:monospace}}
section{{background:#181b22;border:1px solid #2a2f3a;border-radius:10px;padding:16px;margin:16px 0}}
table{{width:100%;border-collapse:collapse;font-size:14px}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #2a2f3a}}
th{{color:#9aa4b2}} .open{{color:#4ade80}} .muted{{color:#8a93a3}}
.rYUKSEK{{color:#f87171;font-weight:700}} .rORTA{{color:#fbbf24;font-weight:700}}
.rDUSUK{{color:#67e8f9;font-weight:700}} .rBILGI{{color:#9aa4b2;font-weight:700}}
</style></head><body>
<h1>MiniMap Raporu</h1>
<p class="muted">{e(scan['tur'])} · Hedef: {e(scan['hedef'])} · {e(scan['tarih'])} · {scan['sure_sn']} sn</p>
{''.join(rows)}
</body></html>"""


def menu_save():
    scan = STATE["last_scan"]
    if not scan:
        warn("Henuz kaydedilecek bir tarama yok. Once bir tarama yap.")
        return
    print(f"  Son tarama: {C.BOLD}{scan['tur']}{C.X} - {scan['hedef']} ({scan['tarih']})")
    print("  [1] TXT   [2] JSON   [3] HTML (tarayicida acilir)   [4] Hepsi")
    choice = ask("Format", "3")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(REPORT_DIR, exist_ok=True)
    base = os.path.join(REPORT_DIR, f"minimap_{stamp}")
    files = []
    if choice in ("1", "4"):
        files.append((f"{base}.txt", report_txt(scan)))
    if choice in ("2", "4"):
        files.append((f"{base}.json", json.dumps(scan, ensure_ascii=False, indent=2)))
    if choice in ("3", "4"):
        files.append((f"{base}.html", report_html(scan)))
    if not files:
        err("Gecersiz secim.")
        return
    for name, content in files:
        with open(name, "w", encoding="utf-8") as f:
            f.write(content)
        ok(f"Kaydedildi: {os.path.abspath(name)}")
    html_files = [n for n, _ in files if n.endswith(".html")]
    if html_files and ask("HTML raporu simdi acilsin mi? (e/h)", "e").lower().startswith("e"):
        open_in_browser(html_files[0])


def open_in_browser(path):
    try:
        webbrowser.open(Path(path).resolve().as_uri())
    except Exception:
        err("Tarayici acilamadi, dosyayi elle ac: " + os.path.abspath(path))


def find_reports():
    groups = {}
    for folder in (REPORT_DIR, os.getcwd()):
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            m = re.fullmatch(r"minimap_(\d{8}_\d{6})\.(txt|json|html)", name)
            if m:
                groups.setdefault(m.group(1), {}).setdefault(m.group(2), os.path.join(folder, name))
    return sorted(groups.items(), reverse=True)


def report_meta(files):
    try:
        if "json" in files:
            with open(files["json"], encoding="utf-8") as f:
                d = json.load(f)
            return d.get("tur", "?"), d.get("hedef", "?")
        if "txt" in files:
            with open(files["txt"], encoding="utf-8", errors="ignore") as f:
                first, second = f.readline(), f.readline()
            return first.split(" - ", 1)[-1].strip(), second.replace("Hedef:", "").strip()
        with open(files["html"], encoding="utf-8", errors="ignore") as f:
            m = re.search(r'class="muted">(.*?) · Hedef: (.*?) · ', f.read())
        if m:
            return htmlmod.unescape(m.group(1)), htmlmod.unescape(m.group(2))
    except (OSError, ValueError):
        pass
    return "?", "?"


def show_report(files):
    if "json" in files:
        try:
            with open(files["json"], encoding="utf-8") as f:
                scan = json.load(f)
            print(f"\n  {C.BOLD}{scan['tur']}{C.X} - {scan['hedef']}  {C.D}({scan['tarih']}, {scan['sure_sn']} sn){C.X}")
            for h in scan["hostlar"]:
                print_host(h, scan.get("protokol", "tcp"))
            STATE["last_scan"] = scan
            print(f"\n{C.D}Bu rapor yuklendi, [9] ile baska formatta da kaydedebilirsin.{C.X}")
        except (OSError, ValueError, KeyError):
            err("JSON dosyasi okunamadi, bozuk olabilir.")
    elif "txt" in files:
        with open(files["txt"], encoding="utf-8", errors="ignore") as f:
            print("\n" + f.read())
    if "html" in files:
        if "json" in files or "txt" in files:
            if ask("HTML halini tarayicida ac? (e/h)", "h").lower().startswith("e"):
                open_in_browser(files["html"])
        else:
            info("Bu rapor sadece HTML, tarayicida aciliyor...")
            open_in_browser(files["html"])


def menu_reports():
    while True:
        reports = find_reports()
        clear()
        print(f"{C.BOLD}{C.CY}  ESKI RAPORLAR{C.X}  {C.D}{REPORT_DIR}{C.X}\n")
        if not reports:
            warn("Henuz kayitli rapor yok. Bir tarama yapip [9] ile kaydet.")
            return
        print(f"  {C.BOLD}{'NO':<5}{'TARIH':<19}{'TUR':<22}{'HEDEF':<24}FORMAT{C.X}")
        for i, (stamp, files) in enumerate(reports, 1):
            kind, target = report_meta(files)
            date = datetime.strptime(stamp, "%Y%m%d_%H%M%S").strftime("%d.%m.%Y %H:%M")
            fmts = "/".join(x.upper() for x in ("txt", "json", "html") if x in files)
            print(f"  {C.G}{i:<5}{C.X}{date:<19}{kind[:20]:<22}{target[:22]:<24}{C.D}{fmts}{C.X}")
        print(f"\n  {C.D}Acmak icin numara yaz, silmek icin basina s koy (orn: s2), geri icin Enter.{C.X}")
        c = ask("Secim", "").lower().replace(" ", "")
        if not c:
            return
        delete = c.startswith("s")
        num = c[1:] if delete else c
        if not num.isdigit() or not 1 <= int(num) <= len(reports):
            err("Gecersiz numara.")
            time.sleep(1)
            continue
        stamp, files = reports[int(num) - 1]
        if delete:
            if ask(f"{num} numarali rapor silinsin mi? (e/h)", "h").lower().startswith("e"):
                for path in files.values():
                    try:
                        os.remove(path)
                    except OSError:
                        err("Silinemedi: " + path)
                ok("Silindi.")
                time.sleep(0.8)
            continue
        show_report(files)
        pause()


def menu_settings():
    while True:
        clear()
        print(f"{C.BOLD}{C.CY}  AYARLAR{C.X}\n")
        print(f"  [1] Thread sayisi (ayni anda kac port)  : {C.G}{SETTINGS['threads']}{C.X}")
        print(f"  [2] TCP timeout (sn)                    : {C.G}{SETTINGS['timeout']}{C.X}")
        print(f"  [3] UDP timeout (sn)                    : {C.G}{SETTINGS['udp_timeout']}{C.X}")
        print(f"  [4] Kapali/filtreli portlari goster     : {C.G}{'Evet' if SETTINGS['show_closed'] else 'Hayir'}{C.X}")
        print(f"  [5] Hiz profili sec (yavas/normal/hizli)")
        print(f"  [0] Geri\n")
        c = ask("Secim", "0")
        try:
            if c == "1":
                SETTINGS["threads"] = max(1, min(2000, int(ask("Thread sayisi (1-2000)", SETTINGS["threads"]))))
            elif c == "2":
                SETTINGS["timeout"] = max(0.05, float(ask("TCP timeout", SETTINGS["timeout"])))
            elif c == "3":
                SETTINGS["udp_timeout"] = max(0.2, float(ask("UDP timeout", SETTINGS["udp_timeout"])))
            elif c == "4":
                SETTINGS["show_closed"] = not SETTINGS["show_closed"]
            elif c == "5":
                p = ask("Profil: [1] Yavas/gizli  [2] Normal  [3] Hizli (yerel ag)", "2")
                SETTINGS.update({"1": {"threads": 50, "timeout": 2.0},
                                 "2": {"threads": 300, "timeout": 0.8},
                                 "3": {"threads": 800, "timeout": 0.3}}.get(p, {}))
            elif c == "0":
                return
        except ValueError:
            err("Sayi girmen lazim.")
            time.sleep(1)


LOGO = r"""
  __  __ ___ _   _ ___ __  __    _    ____
 |  \/  |_ _| \ | |_ _|  \/  |  / \  |  _ \
 | |\/| || ||  \| || || |\/| | / _ \ | |_) |
 | |  | || || |\  || || |  | |/ ___ \|  __/
 |_|  |_|___|_| \_|___|_|  |_/_/   \_\_|
"""

MENU = [
    ("1", "Hizli tarama",            "en yaygin ~110 port", menu_quick),
    ("2", "Ozel port taramasi",      "portlari sen sec", menu_custom),
    ("3", "Tam tarama",              "65535 portun hepsi + servis", menu_full),
    ("4", "Ag kesfi",                "agdaki tum cihazlari bul", menu_discover),
    ("5", "Detayli tarama",          "servis + versiyon + OS + guvenlik", menu_detailed),
    ("6", "UDP taramasi",            "DNS, SNMP, NTP, UPnP...", menu_udp),
    ("7", "Traceroute",              "hedefe giden yolu goster", menu_traceroute),
    ("8", "Ag bilgilerim",           "IP, ag, dis IP", menu_netinfo),
    ("9", "Son sonucu kaydet",       "TXT / JSON / HTML rapor", menu_save),
    ("10", "Eski raporlar",          "kaydettiklerini listele / ac / sil", menu_reports),
    ("11", "Ayarlar",                "hiz, timeout, gorunum", menu_settings),
]


def show_menu():
    clear()
    print(f"{C.CY}{C.BOLD}{LOGO}{C.X}")
    print(f"  {C.D}Python ag tarayici · v2.0 · Sadece izinli sistemlerde kullan{C.X}\n")
    print(f"  {C.D}IP: {get_local_ip()}   Son hedef: {STATE['last_target'] or '-'}   "
          f"Hiz: {SETTINGS['threads']} thread / {SETTINGS['timeout']} sn{C.X}\n")
    for key, name, desc, _ in MENU:
        print(f"  {C.G}[{key:>2}]{C.X} {name:<24}{C.D}{desc}{C.X}")
    print(f"  {C.R}[ 0]{C.X} Cikis\n")


def main():
    actions = {k: fn for k, _, _, fn in MENU}
    while True:
        show_menu()
        try:
            choice = input(f"{C.CY}minimap>{C.X} ").strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n{C.CY}Gorusuruz knk!{C.X}\n")
            return
        try:
            if choice in ("0", "q", "exit", "cikis"):
                print(f"\n{C.CY}Gorusuruz knk!{C.X}\n")
                return
            if choice not in actions:
                warn("Gecersiz secim.")
                time.sleep(0.8)
                continue
            print()
            actions[choice]()
            if actions[choice] not in (menu_settings, menu_reports):
                pause()
        except KeyboardInterrupt:
            print()
            warn("Islem iptal edildi.")
            time.sleep(0.8)
        except EOFError:
            print()
            return


if __name__ == "__main__":
    main()