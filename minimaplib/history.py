import json
import os
import re
from pathlib import Path

from . import config, ui
from .data import TOP_PORTS, UDP_PORTS
from .errors import InputError
from .netutil import parse_ports
from .report import STATE_LABEL, info_text, kind_label, normalize

STAMP_RE = re.compile(r"minimap_(\d{8}_\d{6})\.(txt|json|html)$")


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return normalize(json.load(f))
    except OSError as e:
        raise InputError(f"Rapor okunamadı: {e.strerror or e}")
    except ValueError:
        raise InputError("Rapor bozuk ya da JSON değil.")


def _meta(files):
    try:
        if "json" in files:
            scan = read_json(files["json"])
            hosts = scan["hosts"]
            opened = sum(1 for h in hosts for p in h["ports"] if p["state"] == "open")
            return {"kind": kind_label(scan["scan"]), "target": scan["scan"]["target"],
                    "hosts": len(hosts), "open": opened}
        if "txt" in files:
            with open(files["txt"], encoding="utf-8", errors="ignore") as f:
                first, second = f.readline(), f.readline()
            return {"kind": first.split(" - ", 1)[-1].strip(), "target": second.replace("Hedef:", "").strip(),
                    "hosts": None, "open": None}
    except (InputError, OSError):
        pass
    return {"kind": "?", "target": "?", "hosts": None, "open": None}


def list_reports():
    groups = {}
    for folder in (config.reports_dir(), Path.cwd()):
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            m = STAMP_RE.match(name)
            if m:
                groups.setdefault(m.group(1), {}).setdefault(m.group(2), Path(folder) / name)
    return [{"stamp": s, "files": groups[s], **_meta(groups[s])} for s in sorted(groups, reverse=True)]


def load(ref, items=None):
    ref = str(ref).strip()
    items = items if items is not None else list_reports()
    if ref.isdigit():
        n = int(ref)
        if not 1 <= n <= len(items):
            raise InputError(f"{n} numaralı rapor yok (kayıtlı rapor sayısı: {len(items)})")
        files = items[n - 1]["files"]
        if "json" not in files:
            raise InputError("Bu raporun JSON kaydı yok, yüklenemez ya da karşılaştırılamaz.")
        return read_json(files["json"])
    if Path(ref).is_file():
        return read_json(ref)
    for item in items:
        if item["stamp"] == ref and "json" in item["files"]:
            return read_json(item["files"]["json"])
    raise InputError(f"Rapor bulunamadı: {ref}")


def delete(item):
    removed = 0
    for path in item["files"].values():
        try:
            os.remove(path)
            removed += 1
        except OSError:
            ui.fail(f"Silinemedi: {path}")
    return removed


def print_list(items):
    widths = (5, 18, 22, 24, 9, 0)
    heads = [("NO", ("bold",)), ("TARİH", ("bold",)), ("TÜR", ("bold",)), ("HEDEF", ("bold",)),
             ("AÇIK", ("bold",)), ("FORMAT", ("bold",))]
    ui.out(ui.row(heads, widths))
    for i, item in enumerate(items, 1):
        d = item["stamp"]
        date = f"{d[6:8]}.{d[4:6]}.{d[0:4]} {d[9:11]}:{d[11:13]}"
        fmts = "/".join(x.upper() for x in ("txt", "json", "html") if x in item["files"])
        opened = "-" if item["open"] is None else str(item["open"])
        ui.out(ui.row([(str(i), ("green",)), date, item["kind"][:20], str(item["target"])[:22], opened,
                       (fmts, ("gray",))], widths))


def _scope(scan):
    meta = scan["scan"]
    spec = meta.get("ports_spec")
    if meta.get("type") == "discover" or not spec:
        return None
    try:
        return set(parse_ports(spec))
    except InputError:
        return None


def _open_map(host):
    return {(p["proto"], p["port"]): p for p in host["ports"] if p["state"] == "open"}


def _fingerprint(p):
    http = p.get("http") or {}
    return (p.get("service"), p.get("tls"), p.get("banner"), http.get("server"))


def compare(old, new):
    old, new = normalize(old), normalize(new)
    notes = []
    old_hosts = {h["ip"]: h for h in old["hosts"]}
    new_hosts = {h["ip"]: h for h in new["hosts"]}
    diff = {
        "new_hosts": sorted(set(new_hosts) - set(old_hosts)),
        "gone_hosts": sorted(set(old_hosts) - set(new_hosts)),
        "changed": {}, "notes": notes,
    }
    om, nm = old["scan"], new["scan"]
    if om["protocol"] != nm["protocol"] or "discover" in (om.get("type"), nm.get("type")):
        notes.append("Taramalar farklı türde, sadece cihaz listesi karşılaştırıldı.")
        return diff
    legacy = str(old.get("version", "")).startswith("1.0") or str(new.get("version", "")).startswith("1.0")
    scope_old, scope_new = _scope(old), _scope(new)
    if scope_old is not None and scope_new is not None:
        scope = scope_old & scope_new
        if scope != scope_old or scope != scope_new:
            notes.append(f"Taranan port kümeleri farklı, sadece ortak {len(scope)} port karşılaştırıldı.")
    else:
        scope = None
        notes.append("Eski formatlı rapor: taranan port aralığı bilinmiyor, kapanan portlar yanıltıcı olabilir.")
    for ip in sorted(set(old_hosts) & set(new_hosts)):
        o, n = _open_map(old_hosts[ip]), _open_map(new_hosts[ip])
        in_scope = (lambda key: True) if scope is None else (lambda key: key[1] in scope)
        opened = sorted(k for k in n if k not in o and in_scope(k))
        closed = sorted(k for k in o if k not in n and in_scope(k))
        changed = [] if legacy else sorted(k for k in n if k in o and _fingerprint(n[k]) != _fingerprint(o[k]))
        if opened or closed or changed:
            diff["changed"][ip] = {
                "opened": [(k, n[k]["service"], info_text(n[k])) for k in opened],
                "closed": [(k, o[k]["service"], info_text(o[k])) for k in closed],
                "changed": [(k, info_text(o[k]), info_text(n[k])) for k in changed],
            }
    return diff


def print_compare(old, new, diff):
    old, new = normalize(old), normalize(new)
    ui.out()
    ui.out(ui.paint("Eski: ", "bold") + f"{kind_label(old['scan'])} - {old['scan']['target']} ({old['scan']['started'].replace('T', ' ')})")
    ui.out(ui.paint("Yeni: ", "bold") + f"{kind_label(new['scan'])} - {new['scan']['target']} ({new['scan']['started'].replace('T', ' ')})")
    ui.out()
    for note in diff["notes"]:
        ui.out(ui.paint(f"[!] {note}", "yellow"))
    for ip in diff["new_hosts"]:
        ui.out(ui.paint(f"+ Ağa yeni giren cihaz: {ip}", "green"))
    for ip in diff["gone_hosts"]:
        ui.out(ui.paint(f"- Görünmeyen cihaz: {ip}", "red"))
    for ip, ch in diff["changed"].items():
        ui.out()
        ui.out(ui.paint(ip, "bold"))
        for (proto, port), service, text in ch["opened"]:
            ui.out(ui.paint(f"  + {port}/{proto} yeni açıldı  {service} {text}".rstrip(), "green"))
        for (proto, port), service, text in ch["closed"]:
            ui.out(ui.paint(f"  - {port}/{proto} artık açık değil  {service}".rstrip(), "red"))
        for (proto, port), before, after in ch["changed"]:
            ui.out(ui.paint(f"  ~ {port}/{proto} değişti: '{before}' -> '{after}'", "yellow"))
    if not (diff["new_hosts"] or diff["gone_hosts"] or diff["changed"]):
        ui.out(ui.paint("Fark yok, iki tarama aynı sonucu veriyor.", "green"))
