import ipaddress
import os
import sys
import time
import webbrowser

from . import WARNING, __version__, config, history, netutil, report, runner, ui
from .data import RISK_ORDER
from .errors import InputError, MiniMapError
from .filters import Filter

LOGO = r"""
  __  __ ___ _   _ ___ __  __    _    ____
 |  \/  |_ _| \ | |_ _|  \/  |  / \  |  _ \
 | |\/| || ||  \| || || |\/| | / _ \ | |_) |
 | |  | || || |\  || || |  | |/ ___ \|  __/
 |_|  |_|___|_| \_|___|_|  |_/_/   \_\_|
"""


class Session:
    def __init__(self, cfg):
        self.cfg = cfg
        self.last = None


def clear():
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(ui.paint("\nMenüye dönmek için Enter'a bas...", "gray"))
    except (KeyboardInterrupt, EOFError):
        pass


def pick_target(s, network=True):
    example = "192.168.1.1, site.com" + (", 192.168.1.0/24" if network else "")
    while True:
        value = ui.ask(f"Hedef ({example})", s.cfg["last_target"] or None)
        try:
            targets = netutil.parse_targets(value)
        except InputError as e:
            ui.fail(e)
            continue
        if not network and len(targets) > 1:
            ui.fail("Bu işlem tek hedef ister.")
            continue
        s.cfg["last_target"] = value
        config.save(s.cfg)
        return value


def pick_ports(default):
    while True:
        value = ui.ask("Portlar (22,80,443 | 1-1024 | - hepsi)", default)
        try:
            netutil.parse_ports(value)
            return value
        except InputError as e:
            ui.fail(e)


def do_scan(s, kind, target, ports=None, detect=None):
    scan = runner.run_scan(kind, target, s.cfg, ports, detect)
    s.last = scan
    report.print_scan(scan, Filter.from_cfg(s.cfg))


def m_quick(s):
    do_scan(s, "quick", pick_target(s))


def m_custom(s):
    target = pick_target(s)
    ports = pick_ports("1-1024")
    detect = ui.confirm("Servis tespiti de yapılsın mı?", True)
    do_scan(s, "custom", target, ports, detect)


def m_full(s):
    target = pick_target(s, network=False)
    worst = 65535 / s.cfg["threads"] * s.cfg["timeout"]
    ui.warn(f"65535 port taranacak. En kötü durumda tahmini süre ~{max(1, round(worst / 60))} dk. Ctrl+C ile durdurabilirsin.")
    do_scan(s, "full", target)


def m_discover(s):
    local = netutil.local_ip()
    default = str(ipaddress.ip_network(local + "/24", strict=False)) if local != "127.0.0.1" else None
    ui.info(f"Senin IP adresin: {local}")
    while True:
        value = ui.ask("Taranacak ağ", default)
        try:
            netutil.parse_targets(value)
            break
        except InputError as e:
            ui.fail(e)
    do_scan(s, "discover", value)


def m_detailed(s):
    do_scan(s, "detailed", pick_target(s))


def m_udp(s):
    target = pick_target(s, network=False)
    ports = pick_ports("udp")
    do_scan(s, "udp", target, ports)


def m_trace(s):
    runner.traceroute(pick_target(s, network=False))


def m_info(s):
    ui.out()
    runner.network_info()


def _open_html(path):
    try:
        webbrowser.open(path.resolve().as_uri())
    except Exception:
        ui.fail(f"Tarayıcı açılamadı, dosyayı elle aç: {path}")


def m_save(s):
    if not s.last:
        ui.warn("Henüz kaydedilecek bir tarama yok. Önce bir tarama yap.")
        return
    meta = s.last["scan"]
    ui.out(f"  Son tarama: {report.kind_label(meta)} - {meta['target']}")
    ui.out("  [1] TXT   [2] JSON   [3] HTML   [4] Hepsi")
    choice = ui.ask("Biçim", "3")
    formats = {"1": ("txt",), "2": ("json",), "3": ("html",), "4": ("json", "txt", "html")}.get(choice)
    if not formats:
        ui.fail("Geçersiz seçim.")
        return
    paths = report.save_files(s.last, formats, Filter.from_cfg(s.cfg))
    for path in paths:
        ui.ok(f"Kaydedildi: {path}")
    html_path = next((p for p in paths if p.suffix == ".html"), None)
    if html_path and ui.confirm("HTML rapor şimdi açılsın mı?", True):
        _open_html(html_path)


def _show_item(s, item):
    files = item["files"]
    if "json" in files:
        scan = history.read_json(files["json"])
        s.last = scan
        report.print_scan(scan, Filter.from_cfg(s.cfg))
        ui.out(ui.paint("\nBu rapor yüklendi, [9] ile başka biçimde de kaydedebilirsin.", "gray"))
    elif "txt" in files:
        ui.out("\n" + files["txt"].read_text(encoding="utf-8", errors="ignore"))
    if "html" in files and ui.confirm("HTML halini tarayıcıda aç?", "json" not in files and "txt" not in files):
        _open_html(files["html"])


def m_reports(s):
    while True:
        items = history.list_reports()
        clear()
        ui.out(ui.paint("  ESKİ RAPORLAR", "bold", "cyan") + ui.paint(f"  {config.reports_dir()}", "gray") + "\n")
        if not items:
            ui.warn("Henüz kayıtlı rapor yok. Bir tarama yapıp [9] ile kaydet.")
            return
        history.print_list(items)
        ui.out(ui.paint("\n  Açmak için numara, silmek için s2 gibi yaz, geri dönmek için Enter.", "gray"))
        choice = ui.ask("Seçim", "").lower().replace(" ", "")
        if not choice:
            return
        delete = choice.startswith("s")
        number = choice[1:] if delete else choice
        if not number.isdigit() or not 1 <= int(number) <= len(items):
            ui.fail("Geçersiz numara.")
            time.sleep(1)
            continue
        item = items[int(number) - 1]
        if delete:
            if ui.confirm(f"{number} numaralı rapor silinsin mi?", False):
                history.delete(item)
                ui.ok("Silindi.")
                time.sleep(0.8)
            continue
        _show_item(s, item)
        pause()


def m_compare(s):
    items = history.list_reports()
    if len(items) < 2:
        ui.warn("Karşılaştırmak için en az 2 kayıtlı rapor gerekir. Taramaları [9] ile kaydet.")
        return
    history.print_list(items)
    ui.out()
    old = ui.ask("Eski rapor no", "2")
    new = ui.ask("Yeni rapor no", "1")
    old_scan, new_scan = history.load(old, items), history.load(new, items)
    history.print_compare(old_scan, new_scan, history.compare(old_scan, new_scan))


def settings_screen(s):
    c = s.cfg
    worst = 1000 / c["threads"] * c["timeout"]
    yn = lambda v: "Evet" if v else "Hayır"
    clear()
    ui.out(ui.paint("  AYARLAR", "bold", "cyan") + "\n")
    ui.out(f"  [1] Thread sayısı            : {ui.paint(c['threads'], 'green')}")
    ui.out(f"  [2] TCP timeout (sn)         : {ui.paint(c['timeout'], 'green')}")
    ui.out(f"  [3] UDP timeout (sn)         : {ui.paint(c['udp_timeout'], 'green')}")
    ui.out(f"  [4] Kapalı/filtreli göster   : {ui.paint(yn(c['show_all']), 'green')}")
    ui.out("  [5] Hız profili (yavaş / normal / hızlı)")
    ui.out(f"  [6] Port filtresi            : {ui.paint(c['filter_ports'] or '-', 'green')}")
    ui.out(f"  [7] Servis filtresi          : {ui.paint(c['filter_services'] or '-', 'green')}")
    ui.out(f"  [8] En düşük risk seviyesi   : {ui.paint(c['min_risk'] or '-', 'green')}")
    ui.out("  [9] Filtreleri temizle")
    ui.out("  [0] Geri\n")
    ui.out(ui.paint(f"  1000 port için en kötü durum tahmini: ~{worst:.1f} sn", "gray"))
    ui.out(ui.paint("  Thread artarsa tarama hızlanır ama modem/ağ cihazı zorlanır, cevaplar kaçabilir.", "gray"))
    ui.out(ui.paint("  Timeout kısaysa hızlıdır ama yavaş cevap veren portlar 'filtreli' görünebilir.\n", "gray"))


def m_settings(s):
    c = s.cfg
    while True:
        settings_screen(s)
        choice = ui.ask("Seçim", "0")
        try:
            if choice == "1":
                c["threads"] = int(ui.ask("Thread sayısı (1-2000)", c["threads"]))
            elif choice == "2":
                c["timeout"] = float(ui.ask("TCP timeout (0.05-30)", c["timeout"]))
            elif choice == "3":
                c["udp_timeout"] = float(ui.ask("UDP timeout (0.2-30)", c["udp_timeout"]))
            elif choice == "4":
                c["show_all"] = not c["show_all"]
            elif choice == "5":
                name = ui.ask("Profil: yavas / normal / hizli", "normal").lower()
                if name in config.PROFILES:
                    c.update(config.PROFILES[name])
                else:
                    ui.fail("Geçersiz profil.")
                    time.sleep(1)
            elif choice == "6":
                value = ui.ask("Port filtresi (boş = kapat)", "")
                if value:
                    netutil.parse_ports(value)
                c["filter_ports"] = value
            elif choice == "7":
                c["filter_services"] = ui.ask("Servis filtresi, virgülle (http,ssh | boş = kapat)", "")
            elif choice == "8":
                value = ui.ask(f"Risk seviyesi ({', '.join(RISK_ORDER)} | boş = kapat)", "").lower()
                if value and value not in RISK_ORDER:
                    ui.fail("Geçersiz seviye.")
                    time.sleep(1)
                else:
                    c["min_risk"] = value
            elif choice == "9":
                c.update(filter_ports="", filter_services="", min_risk="", show_all=False)
            elif choice == "0":
                config.save(c)
                return
        except ValueError:
            ui.fail("Sayı girmen lazım.")
            time.sleep(1)
        except InputError as e:
            ui.fail(e)
            time.sleep(1.5)
        c.update(config.sanitize(c))
        config.save(c)


MENU = [
    ("1", "Hızlı tarama", "en yaygın ~107 port", m_quick),
    ("2", "Özel port taraması", "portları sen seç", m_custom),
    ("3", "Tam tarama", "65535 portun hepsi + servis", m_full),
    ("4", "Ağ keşfi", "ağdaki cihazları bul (MAC + üretici)", m_discover),
    ("5", "Detaylı tarama", "servis + HTTP başlığı + OS + güvenlik", m_detailed),
    ("6", "UDP taraması", "DNS, SNMP, NTP, UPnP...", m_udp),
    ("7", "Traceroute", "hedefe giden yolu göster", m_trace),
    ("8", "Ağ bilgilerim", "IP, ağ, dış IP", m_info),
    ("9", "Son sonucu kaydet", "TXT / JSON / HTML rapor", m_save),
    ("10", "Eski raporlar", "listele / aç / sil", m_reports),
    ("11", "Rapor karşılaştır", "yeni açılan portlar, yeni cihazlar", m_compare),
    ("12", "Ayarlar", "hız, timeout, filtreler", m_settings),
]
NO_PAUSE = {m_reports, m_settings}


def show_menu(s):
    clear()
    ui.out(ui.paint(LOGO, "cyan", "bold"))
    ui.out(ui.paint(f"  Python ağ tarayıcı · v{__version__}", "gray"))
    ui.out(ui.paint(f"  {WARNING}", "yellow") + "\n")
    ui.out(ui.paint(f"  IP: {netutil.local_ip()}   Son hedef: {s.cfg['last_target'] or '-'}   "
                    f"Hız: {s.cfg['threads']} thread / {s.cfg['timeout']} sn", "gray") + "\n")
    for key, name, desc, _ in MENU:
        ui.out(f"  {ui.paint('[' + key.rjust(2) + ']', 'green')} {name:<20}{ui.paint(desc, 'gray')}")
    ui.out(f"  {ui.paint('[ 0]', 'red')} Çıkış\n")


def run(cfg):
    s = Session(cfg)
    actions = {key: fn for key, _, _, fn in MENU}
    while True:
        show_menu(s)
        try:
            choice = input(ui.paint("minimap> ", "cyan")).strip().lower()
        except (KeyboardInterrupt, EOFError):
            ui.out("\n\nGörüşürüz knk!\n")
            return 0
        if choice in ("0", "q", "exit", "cikis", "çıkış"):
            ui.out("\nGörüşürüz knk!\n")
            return 0
        action = actions.get(choice)
        if not action:
            ui.warn("Geçersiz seçim.")
            time.sleep(0.8)
            continue
        ui.out()
        try:
            action(s)
        except KeyboardInterrupt:
            ui.end_bar()
            ui.warn("İşlem iptal edildi.")
        except EOFError:
            return 0
        except MiniMapError as e:
            ui.fail(e)
        except OSError as e:
            ui.fail(f"Sistem hatası: {e.strerror or e}")
        if action not in NO_PAUSE:
            pause()
