import json
from pathlib import Path

from . import ui
from .data import RISK_ORDER

DEFAULTS = {
    "threads": 300,
    "timeout": 0.8,
    "udp_timeout": 2.0,
    "show_all": False,
    "filter_ports": "",
    "filter_services": "",
    "min_risk": "",
    "last_target": "",
}

PROFILES = {
    "yavas": {"threads": 50, "timeout": 2.0, "udp_timeout": 3.0},
    "normal": {"threads": 300, "timeout": 0.8, "udp_timeout": 2.0},
    "hizli": {"threads": 800, "timeout": 0.3, "udp_timeout": 1.0},
}


def config_path():
    return Path.home() / ".minimap" / "config.json"


def reports_dir():
    return Path.home() / "minimap_raporlar"


def sanitize(raw):
    cfg = dict(DEFAULTS)
    if not isinstance(raw, dict):
        return cfg
    try:
        cfg["threads"] = min(2000, max(1, int(raw.get("threads", cfg["threads"]))))
        cfg["timeout"] = min(30.0, max(0.05, float(raw.get("timeout", cfg["timeout"]))))
        cfg["udp_timeout"] = min(30.0, max(0.2, float(raw.get("udp_timeout", cfg["udp_timeout"]))))
    except (TypeError, ValueError):
        pass
    cfg["show_all"] = bool(raw.get("show_all", False))
    for key in ("filter_ports", "filter_services", "min_risk", "last_target"):
        if isinstance(raw.get(key), str):
            cfg[key] = raw[key]
    if cfg["min_risk"] not in ("", *RISK_ORDER):
        cfg["min_risk"] = ""
    return cfg


def load():
    path = config_path()
    if not path.exists():
        return dict(DEFAULTS)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        ui.warn("Ayar dosyası okunamadı, varsayılan ayarlar kullanılıyor.")
        return dict(DEFAULTS)
    return sanitize(raw)


def save(cfg):
    path = config_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(sanitize(cfg), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
        return True
    except OSError as e:
        ui.warn(f"Ayarlar kaydedilemedi: {e.strerror or e}")
        return False
