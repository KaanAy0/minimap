import html
import json
from datetime import datetime
from pathlib import Path

from . import __version__, config, ui
from .data import RISK_LABEL, RISK_STYLE, risk_for
from .errors import InputError

SCHEMA = 2

KINDS = {
    "quick": "Hızlı tarama", "detailed": "Detaylı tarama", "custom": "Özel port taraması",
    "full": "Tam tarama", "udp": "UDP taraması", "discover": "Ağ keşfi",
}

STATE_LABEL = {"open": "açık", "closed": "kapalı", "filtered": "filtreli", "no-response": "yanıtsız"}
STATE_STYLE = {"open": "green", "closed": "red", "filtered": "yellow", "no-response": "yellow"}

UDP_NOTE = (
    "UDP'de 'yanıtsız' = cevap gelmedi. Port açık olabilir (servis sessiz kalmış), "
    "güvenlik duvarı engelliyor olabilir ya da kapalı port ICMP hız sınırına takılmış olabilir. "
    "Sadece 'açık' kesin cevap alınan portlardır."
)


def kind_label(meta):
    return KINDS.get(meta.get("type"), meta.get("label") or meta.get("type") or "?")


def build_scan(kind, target, proto, hosts, started, duration, ports_spec, partial, perf):
    return {
        "schema": SCHEMA,
        "tool": "minimap",
        "version": __version__,
        "scan": {
            "type": kind, "target": target, "protocol": proto,
            "started": started.isoformat(timespec="seconds"),
            "duration_sec": round(duration, 2), "ports_spec": ports_spec,
            "partial": partial, "performance": perf,
        },
        "hosts": hosts,
    }


def _count(ports):
    summary = {"scanned": len(ports), "open": 0, "closed": 0, "filtered": 0, "no_response": 0}
    for p in ports:
        summary[p["state"].replace("-", "_")] += 1
    return summary


def normalize(data):
    if not isinstance(data, dict):
        raise InputError("Rapor biçimi tanınmadı.")
    if data.get("schema") == SCHEMA and "scan" in data and "hosts" in data:
        return data
    if "hostlar" not in data:
        raise InputError("Rapor biçimi tanınmadı.")
    proto = data.get("protokol", "tcp")
    try:
        started = datetime.strptime(data.get("tarih", ""), "%Y-%m-%d %H:%M:%S").isoformat(timespec="seconds")
    except ValueError:
        started = data.get("tarih", "")
    hosts = []
    for old in data["hostlar"]:
        ports = []
        for p in old.get("ports", []):
            state = "no-response" if p.get("state") == "open|filtered" else p.get("state", "filtered")
            ports.append({
                "port": p.get("port"), "proto": proto, "state": state,
                "service": p.get("service", ""), "reason": "", "banner": p.get("info", ""),
                "http": None, "tls": None,
            })
        hosts.append({
            "ip": old.get("ip", "?"), "hostname": old.get("hostname", ""), "mac": old.get("mac", ""),
            "vendor": "", "os": old.get("os", ""), "ttl": old.get("ttl"), "ports": ports,
            "summary": _count(ports),
        })
    return {
        "schema": SCHEMA, "tool": "minimap", "version": "1.0-1.1",
        "scan": {
            "type": data.get("tur", "?"), "label": data.get("tur", "?"), "target": data.get("hedef", "?"),
            "protocol": proto, "started": started, "duration_sec": data.get("sure_sn", 0),
            "ports_spec": None, "partial": False, "performance": {},
        },
        "hosts": hosts,
    }


def info_text(p):
    parts = []
    if p.get("tls"):
        parts.append(f"[{p['tls']}]")
    h = p.get("http")
    if h:
        bits = []
        if h.get("status"):
            bits.append(str(h["status"]))
        for key in ("server", "powered_by"):
            if h.get(key):
                bits.append(h[key])
        if h.get("title"):
            bits.append('"' + h["title"] + '"')
        if h.get("location"):
            bits.append("-> " + h["location"])
        parts.append(" ".join(bits))
    elif p.get("banner"):
        parts.append(p["banner"])
    return " ".join(parts)


def _title(host):
    return f"{host['ip']} ({host['hostname']})" if host.get("hostname") else host["ip"]


def _risk_notes(host):
    notes = []
    for p in host["ports"]:
        risk = risk_for(p["proto"], p["port"])
        if risk and p["state"] == "open":
            notes.append((p["port"], p["proto"], risk[0], risk[1]))
    return notes


def _hidden_text(host, shown_ports):
    summary = host.get("summary") or {}
    closed, filtered = summary.get("closed", 0), summary.get("filtered", 0)
    pieces = []
    shown = {(p["port"], p["proto"]) for p in shown_ports}
    hidden_open = sum(1 for p in host.get("_all", []) if p["state"] in ("open", "no-response")
                      and (p["port"], p["proto"]) not in shown)
    if hidden_open:
        pieces.append(f"{hidden_open} açık/yanıtsız port filtre nedeniyle")
    if not any(p["state"] in ("closed", "filtered") for p in shown_ports):
        if closed:
            pieces.append(f"{closed} kapalı")
        if filtered:
            pieces.append(f"{filtered} filtreli")
    return ", ".join(pieces)


def print_discovery(scan):
    hosts = scan["hosts"]
    if not hosts:
        ui.out(ui.paint("  Canlı cihaz bulunamadı.", "yellow"))
        return
    widths = (17, 19, 22, 30, 24)
    ui.out(ui.row([("IP", ("bold",)), ("MAC", ("bold",)), ("ÜRETİCİ", ("bold",)),
                   ("TAHMİNİ SİSTEM", ("bold",)), ("AD", ("bold",))], widths))
    for h in hosts:
        vendor = h.get("vendor", "")
        ui.out(ui.row([h["ip"], h.get("mac") or "-", vendor[:20] or "-", (h.get("os") or "-")[:28],
                       (h.get("hostname") or "-")[:24]], widths))


def print_host(host, flt_hidden=""):
    ports = host["ports"]
    ui.out()
    ui.out(ui.paint(_title(host), "bold", "white"))
    if host.get("mac"):
        vendor = f"  ({host['vendor']})" if host.get("vendor") else ""
        ui.out(f"  MAC        : {host['mac']}{vendor}")
    if host.get("os"):
        ui.out(f"  Sistem     : {ui.paint(host['os'], 'magenta')}")
    if flt_hidden:
        ui.out(ui.paint(f"  Gösterilmeyen: {flt_hidden}", "gray"))
    if not ports:
        ui.out(ui.paint("  Gösterilecek port yok.", "yellow"))
        return
    widths = (12, 12, 16)
    ui.out()
    ui.out(ui.row([("PORT", ("bold",)), ("DURUM", ("bold",)), ("SERVİS", ("bold",)), ("BİLGİ", ("bold",))],
                  widths + (0,)))
    for p in ports:
        state = STATE_LABEL.get(p["state"], p["state"])
        ui.out(ui.row([f"{p['port']}/{p['proto']}", (state, (STATE_STYLE.get(p["state"], ""),)),
                       p["service"], (info_text(p), ("gray",))], widths + (0,)))
    notes = _risk_notes(host)
    if notes:
        ui.out()
        ui.out(ui.paint("  Güvenlik notları:", "bold"))
        for port, proto, level, text in notes:
            tag = ui.paint(f"[{RISK_LABEL[level]}]", RISK_STYLE[level])
            ui.out(f"   {tag} {port}/{proto}: {text}")


def print_footer(scan):
    meta = scan["scan"]
    perf = meta.get("performance") or {}
    hosts = scan["hosts"]
    ui.out()
    line = f"Süre: {meta['duration_sec']} sn"
    if perf.get("hosts_scanned") is not None:
        line += f" · {perf['hosts_scanned']} cihaz"
    if perf.get("ports_scanned"):
        line += f" · {perf['ports_scanned']} port · ~{perf.get('ports_per_sec', 0)} port/sn"
    ui.out(ui.paint(line, "green"))
    if perf.get("threads"):
        extra = f"Ayar: {perf['threads']} thread, {perf['timeout']} sn timeout"
        ui.out(ui.paint(extra, "gray"))
    if meta.get("partial"):
        ui.out(ui.paint("Tarama yarıda kesildi, sonuçlar eksik olabilir.", "yellow"))
    scanned = sum((h.get("summary") or {}).get("scanned", 0) for h in hosts)
    filtered = sum((h.get("summary") or {}).get("filtered", 0) for h in hosts)
    if meta["protocol"] == "tcp" and scanned >= 20 and filtered / max(scanned, 1) > 0.5:
        ui.out(ui.paint(
            f"Portların %{filtered * 100 // scanned}'i 'filtreli' (cevap gelmedi). Güvenlik duvarı olabilir; "
            "hedef uzaksa timeout'u artırıp (--timeout 2) tekrar dene.", "yellow"))
    if meta["protocol"] == "udp":
        ui.out(ui.paint(UDP_NOTE, "gray"))


def print_scan(scan, flt):
    from . import filters
    meta = scan["scan"]
    shown = filters.apply(scan, flt)
    ui.out()
    ui.out(ui.paint(f"{kind_label(meta)} - {meta['target']}", "bold") +
           ui.paint(f"  ({meta['started'].replace('T', ' ')})", "gray"))
    if meta.get("type") == "discover":
        print_discovery(shown)
        ui.out()
        ui.out(ui.paint(f"{len(shown['hosts'])} cihaz bulundu, {meta['duration_sec']} sn.", "green"))
        return
    originals = {h["ip"]: h for h in scan["hosts"]}
    for host in shown["hosts"]:
        host["_all"] = originals[host["ip"]]["ports"]
        print_host(host, _hidden_text(host, host["ports"]))
    if not shown["hosts"] and flt.active():
        ui.out(ui.paint("  Filtreyle eşleşen sonuç yok.", "yellow"))
    print_footer(scan)


def to_txt(scan):
    meta = scan["scan"]
    lines = [f"MiniMap Raporu - {kind_label(meta)}", f"Hedef: {meta['target']}",
             f"Tarih: {meta['started'].replace('T', ' ')}   Süre: {meta['duration_sec']} sn", "=" * 60]
    for h in scan["hosts"]:
        lines.append("")
        lines.append(f"Host: {_title(h)}")
        if h.get("mac"):
            lines.append(f"MAC: {h['mac']} {h.get('vendor', '')}".rstrip())
        if h.get("os"):
            lines.append(f"Sistem tahmini: {h['os']}")
        for p in h["ports"]:
            lines.append(f"  {p['port']}/{p['proto']:<5}{STATE_LABEL.get(p['state'], p['state']):<10}"
                         f"{p['service']:<16}{info_text(p)}".rstrip())
        for port, proto, level, text in _risk_notes(h):
            lines.append(f"    [{RISK_LABEL[level]}] {port}/{proto}: {text}")
    if meta["protocol"] == "udp":
        lines += ["", UDP_NOTE]
    return "\n".join(lines) + "\n"


def to_html(scan):
    e = html.escape
    meta = scan["scan"]
    sections = []
    for h in scan["hosts"]:
        rows = "".join(
            f"<tr><td>{p['port']}/{p['proto']}</td><td class='s-{p['state'].replace('-', '')}'>"
            f"{STATE_LABEL.get(p['state'], p['state'])}</td><td>{e(p['service'])}</td><td>{e(info_text(p))}</td></tr>"
            for p in h["ports"])
        table = (f"<table><tr><th>Port</th><th>Durum</th><th>Servis</th><th>Bilgi</th></tr>{rows}</table>"
                 if rows else "<p class='muted'>Gösterilecek port yok.</p>")
        notes = "".join(
            f"<li><b class='r-{lvl}'>{RISK_LABEL[lvl]}</b> {port}/{proto}: {e(text)}</li>"
            for port, proto, lvl, text in _risk_notes(h))
        notes = f"<ul>{notes}</ul>" if notes else ""
        meta_line = " · ".join(x for x in (h.get("hostname"), h.get("mac"), h.get("vendor"), h.get("os")) if x)
        sections.append(f"<section><h2>{e(h['ip'])}</h2><p class='muted'>{e(meta_line)}</p>{table}{notes}</section>")
    udp = f"<p class='muted'>{e(UDP_NOTE)}</p>" if meta["protocol"] == "udp" else ""
    return f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MiniMap Raporu</title>
<style>
:root{{--bg:#fff;--fg:#1c1f24;--card:#f4f6f8;--line:#d9dee4;--muted:#667085}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1115;--fg:#e6e6e6;--card:#181b22;--line:#2a2f3a;--muted:#8a93a3}}}}
body{{font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px}}
section{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:16px 0}}
h2{{margin:0 0 4px;font-family:monospace}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}}
.muted{{color:var(--muted)}} .s-open{{color:#16a34a}} .s-noresponse,.s-filtered{{color:#d97706}} .s-closed{{color:#dc2626}}
.r-yuksek{{color:#dc2626}} .r-orta{{color:#d97706}} .r-dusuk{{color:#0891b2}} .r-bilgi{{color:var(--muted)}}
</style></head><body>
<h1>MiniMap Raporu</h1>
<p class="muted">{e(kind_label(meta))} · Hedef: {e(str(meta['target']))} · {e(meta['started'].replace('T', ' '))} · {meta['duration_sec']} sn</p>
{''.join(sections)}{udp}
</body></html>"""


def to_json(scan):
    return json.dumps(scan, ensure_ascii=False, indent=2)


def write_file(scan, path, fmt, flt=None):
    from . import filters
    shown = filters.apply(scan, flt) if flt else scan
    content = {"json": lambda: to_json(scan), "txt": lambda: to_txt(shown), "html": lambda: to_html(shown)}[fmt]()
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as e:
        raise InputError(f"Dosya yazılamadı ({path}): {e.strerror or e}")
    return path


def save_files(scan, formats, flt=None):
    stamp = datetime.fromisoformat(scan["scan"]["started"]).strftime("%Y%m%d_%H%M%S") \
        if scan["scan"]["started"] else datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = config.reports_dir()
    return [write_file(scan, folder / f"minimap_{stamp}.{fmt}", fmt, flt) for fmt in formats]
