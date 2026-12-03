import argparse
import sys
from pathlib import Path

from . import WARNING, __version__, config, history, menu, oui, report, runner, ui
from .data import RISK_ORDER
from .errors import InputError, MiniMapError
from .filters import Filter

MODES = {"hizli": "quick", "detay": "detailed", "tam": "full", "ozel": "custom", "udp": "udp", "kesif": "discover"}


def build_parser():
    p = argparse.ArgumentParser(
        prog="minimap",
        description="MiniMap - menülü ağ tarama aracı. Argümansız çalıştırırsan menü açılır.",
        epilog=WARNING,
    )
    p.add_argument("host", nargs="?", help="hedef (--target ile aynı)")
    p.add_argument("-t", "--target", help="IP, alan adı, 192.168.1.0/24 ya da 192.168.1.10-50")
    p.add_argument("-p", "--ports", help="22,80 | 1-1024 | - (hepsi) | top")
    p.add_argument("-m", "--mode", choices=MODES, help="hizli, detay, tam, ozel, udp, kesif (varsayılan: hizli)")
    p.add_argument("-d", "--detect", action="store_true", help="açık portlarda servis/HTTP tespiti yap")
    p.add_argument("-o", "--output", help="sonucu dosyaya yaz (.json, .txt, .html)")
    p.add_argument("--format", choices=("json", "txt", "html"), help="çıktı dosyası biçimi")
    p.add_argument("--json", action="store_true", help="sonucu JSON olarak ekrana yaz (durum mesajları gizlenir)")
    p.add_argument("--save", action="store_true", help="sonucu rapor geçmişine kaydet")
    p.add_argument("--threads", type=int, help="aynı anda denenen port sayısı")
    p.add_argument("--timeout", type=float, help="TCP port başına bekleme (sn)")
    p.add_argument("--udp-timeout", type=float, help="UDP port başına bekleme (sn)")
    p.add_argument("--all", action="store_true", help="kapalı/filtreli portları da göster")
    p.add_argument("--filter-port", help="sadece bu portları göster (22,80,8000-9000)")
    p.add_argument("--filter-service", help="sadece bu servisleri göster (http,ssh)")
    p.add_argument("--min-risk", choices=list(RISK_ORDER), help="en az bu risk seviyesindekileri göster")
    p.add_argument("--yes", action="store_true", help="özel ağ dışı hedef uyarısını onayla")
    p.add_argument("--no-color", action="store_true", help="renkleri kapat")
    p.add_argument("-q", "--quiet", action="store_true", help="durum mesajlarını gizle")
    p.add_argument("--menu", action="store_true", help="menüyü aç")
    p.add_argument("--list-reports", action="store_true", help="kayıtlı raporları listele")
    p.add_argument("--show-report", metavar="NO", help="kayıtlı raporu göster (numara, yol ya da zaman damgası)")
    p.add_argument("--compare", nargs=2, metavar=("ESKI", "YENI"), help="iki raporu karşılaştır")
    p.add_argument("--trace", metavar="HEDEF", help="traceroute")
    p.add_argument("--info", action="store_true", help="ağ bilgilerini göster")
    p.add_argument("--update-oui", action="store_true", help="IEEE'den tam MAC üretici listesini indir")
    p.add_argument("--version", action="version", version=f"MiniMap {__version__}")
    return p


def _apply_overrides(args, cfg):
    if args.threads is not None:
        cfg["threads"] = args.threads
    if args.timeout is not None:
        cfg["timeout"] = args.timeout
    if args.udp_timeout is not None:
        cfg["udp_timeout"] = args.udp_timeout
    if args.all:
        cfg["show_all"] = True
    if args.filter_port:
        cfg["filter_ports"] = args.filter_port
    if args.filter_service:
        cfg["filter_services"] = args.filter_service
    if args.min_risk:
        cfg["min_risk"] = args.min_risk
    cfg.update(config.sanitize(cfg))


def _output_format(args):
    if args.format:
        return args.format
    suffix = Path(args.output).suffix.lower().lstrip(".")
    return suffix if suffix in ("json", "txt", "html") else "json"


def _dispatch(args, parser):
    cfg = config.load()
    _apply_overrides(args, cfg)
    flt = Filter.from_cfg(cfg)

    if args.update_oui:
        ui.info("IEEE MAC üretici listesi indiriliyor...")
        try:
            count = oui.update()
        except Exception as e:
            raise MiniMapError(f"Liste indirilemedi: {e}")
        ui.ok(f"{count} üretici kaydı hazır ({oui.oui_file()})")
        return 0
    if args.info:
        runner.network_info()
        return 0
    if args.trace:
        runner.traceroute(args.trace)
        return 0
    if args.list_reports:
        items = history.list_reports()
        if not items:
            ui.warn("Kayıtlı rapor yok.")
        else:
            history.print_list(items)
        return 0
    if args.show_report:
        report.print_scan(history.load(args.show_report), flt)
        return 0
    if args.compare:
        items = history.list_reports()
        old, new = history.load(args.compare[0], items), history.load(args.compare[1], items)
        history.print_compare(old, new, history.compare(old, new))
        return 0

    target = args.target or args.host
    if args.menu or not target:
        if not sys.stdin.isatty() and not args.menu:
            parser.print_usage(sys.stderr)
            ui.fail("Hedef belirtilmedi (-t HEDEF).")
            return 2
        return menu.run(cfg)

    kind = MODES[args.mode] if args.mode else ("custom" if args.ports else "quick")
    if kind == "custom" and not args.ports:
        raise InputError("Özel tarama için -p ile port belirtmelisin.")
    scan = runner.run_scan(kind, target, cfg, args.ports, True if args.detect else None, args.yes)

    if args.json:
        ui.out(report.to_json(scan))
    else:
        report.print_scan(scan, flt)
    if args.output:
        fmt = _output_format(args)
        path = report.write_file(scan, args.output, fmt, flt)
        ui.ok(f"Kaydedildi: {path.resolve()}")
    if args.save:
        for path in report.save_files(scan, ("json", "txt", "html"), flt):
            ui.ok(f"Kaydedildi: {path}")
    return 130 if scan["scan"]["partial"] else 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    ui.setup(color=not args.no_color, quiet=args.quiet or args.json)
    try:
        return _dispatch(args, parser)
    except KeyboardInterrupt:
        ui.end_bar()
        ui.warn("İptal edildi.")
        return 130
    except InputError as e:
        ui.fail(e)
        return 2
    except MiniMapError as e:
        ui.fail(e)
        return 1
    except BrokenPipeError:
        return 0
    except PermissionError as e:
        ui.fail(f"İzin hatası: {e.strerror or e}")
        return 1
    except OSError as e:
        ui.fail(f"Sistem hatası: {e.strerror or e}")
        return 1
