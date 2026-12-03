import platform
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime

from . import WARNING, discovery, netutil, oui, report, scanner, services, ui
from .data import UDP_PORTS
from .errors import InputError, ScanError


def make_host(ip, hostname=""):
    return {"ip": ip, "hostname": hostname, "mac": "", "vendor": "", "os": "", "ttl": None,
            "ports": [], "summary": {}}


def ensure_permission(targets, assume_yes):
    outside = [t for t in targets if not netutil.is_private(t)]
    if not outside:
        return
    ui.warn(f"{outside[0]} özel ağ dışında ({len(outside)} adres).")
    ui.warn(WARNING)
    if assume_yes:
        return
    if not sys.stdin.isatty():
        raise InputError("Özel ağ dışındaki hedefler için onay gerekiyor, komuta --yes ekle.")
    if not ui.confirm("Bu hedefi taramak için iznin var mı?", False):
        raise InputError("Tarama iptal edildi.")


def resolve_ports(kind, spec):
    if kind in ("quick", "detailed"):
        return netutil.parse_ports("top"), "top"
    if kind == "full":
        return netutil.parse_ports("-"), "1-65535"
    if kind == "udp":
        spec = spec or "udp"
        return netutil.parse_ports(spec), spec
    return netutil.parse_ports(spec), spec


def _identify_open(ip, entries, timeout):
    targets = [e for e in entries if e["state"] == "open"]
    if not targets:
        return
    ui.info(f"{ip}: {len(targets)} açık portta servis tespiti yapılıyor")
    found, _ = scanner.run_parallel(lambda e: (e["port"], services.identify(ip, e["port"], timeout)),
                                    targets, 20, None, "servis")
    by_port = dict(found)
    for e in targets:
        res = by_port.get(e["port"])
        if res:
            e["banner"], e["http"], e["tls"] = res["banner"], res["http"], res["tls"]
            e["service"] = services.refine(e["service"], e)


def run_scan(kind, target, cfg, ports_spec=None, detect=None, assume_yes=False):
    targets = netutil.parse_targets(target)
    ensure_permission(targets, assume_yes)
    started = datetime.now()
    t0 = time.perf_counter()
    threads, timeout = cfg["threads"], cfg["timeout"]

    if kind == "discover":
        hosts, interrupted = discovery.sweep(targets, threads)
        perf = {"threads": min(threads, 128), "timeout": 1.0, "hosts_scanned": len(targets)}
        return report.build_scan("discover", target, "tcp", hosts, started,
                                 time.perf_counter() - t0, None, interrupted, perf)

    if kind in ("udp", "full") and len(targets) > 1:
        raise InputError("Bu tarama türü tek hedef ister, ağ aralığı verme.")
    ports, spec = resolve_ports(kind, ports_spec)
    udp = kind == "udp"
    if udp:
        timeout = cfg["udp_timeout"]
    if detect is None:
        detect = kind in ("detailed", "full")
    keep_all = cfg.get("show_all", False)

    interrupted = False
    if len(targets) > 1:
        hosts, interrupted = discovery.sweep(targets, threads)
        if hosts:
            ui.ok(f"{len(hosts)} canlı cihaz bulundu, portlar taranıyor...")
        else:
            ui.warn("Canlı cihaz bulunamadı.")
    else:
        hosts = [make_host(targets[0], netutil.reverse_dns(targets[0]))]

    ports_scanned = errors_total = 0
    for host in ([] if interrupted else hosts):
        ip = host["ip"]
        try:
            scan_fn = scanner.scan_udp if udp else scanner.scan_tcp
            entries, interrupted, errs = scan_fn(ip, ports, threads, timeout)
        except ScanError as e:
            if len(hosts) == 1:
                raise
            ui.warn(str(e))
            continue
        errors_total += errs
        ports_scanned += len(entries)
        if detect and not udp and not interrupted:
            _identify_open(ip, entries, timeout)
            if host["ttl"] is None:
                host["ttl"] = discovery.ping(ip)[1]
            open_entries = [e for e in entries if e["state"] == "open"]
            host["os"] = discovery.guess_os(host["ttl"], [e["port"] for e in open_entries],
                                            [report.info_text(e) for e in open_entries])
        host["summary"] = report._count(entries)
        host["ports"] = [e for e in entries if keep_all or e["state"] in ("open", "no-response")]
        if interrupted:
            break

    macs = discovery.arp_table()
    for host in hosts:
        if not host["mac"] and host["ip"] in macs:
            host["mac"] = macs[host["ip"]]
            host["vendor"] = oui.vendor(host["mac"])

    duration = time.perf_counter() - t0
    perf = {
        "threads": min(threads, 100) if udp else threads, "timeout": timeout, "hosts_scanned": len(hosts),
        "ports_scanned": ports_scanned, "ports_per_sec": round(ports_scanned / duration) if duration else 0,
        "errors": errors_total,
    }
    return report.build_scan(kind, target, "udp" if udp else "tcp", hosts, started, duration, spec,
                             interrupted, perf)


def traceroute(target):
    ip = netutil.parse_targets(target)[0]
    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-w", "1000", ip]
    else:
        cmd = ["traceroute", "-n", ip]
    if not shutil.which(cmd[0]):
        hint = "" if platform.system() == "Windows" else " (kurmak için: sudo apt install traceroute)"
        raise InputError(f"'{cmd[0]}' komutu bu sistemde yok{hint}.")
    ui.info(f"{ip} adresine giden yol izleniyor (Ctrl+C ile durdur)")
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        ui.warn("Durduruldu.")


def network_info(public=True):
    local = netutil.local_ip()
    ui.out(f"  Bilgisayar adı : {platform.node()}")
    ui.out(f"  Yerel IP       : {local}")
    if local != "127.0.0.1":
        import ipaddress
        ui.out(f"  Muhtemel ağ    : {ipaddress.ip_network(local + '/24', strict=False)}")
    ui.out(f"  İşletim sistemi: {platform.system()} {platform.release()}")
    ui.out(f"  OUI tablosu    : {oui.table_size()} kayıt")
    if public:
        try:
            with urllib.request.urlopen("https://api.ipify.org", timeout=4) as r:
                ui.out(f"  Dış (public) IP: {r.read().decode().strip()}")
        except Exception:
            ui.out("  Dış (public) IP: alınamadı (internet yok olabilir)")
