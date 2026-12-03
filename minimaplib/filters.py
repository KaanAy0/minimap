import copy

from . import ui
from .data import RISK_ORDER, risk_for
from .errors import InputError
from .netutil import parse_ports


class Filter:
    def __init__(self, show_all=False, ports=None, services=None, min_risk=""):
        self.show_all = show_all
        self.ports = set(ports or ())
        self.services = [s.lower() for s in (services or ())]
        self.min_risk = min_risk if min_risk in RISK_ORDER else ""

    @classmethod
    def from_cfg(cls, cfg):
        ports = ()
        if cfg.get("filter_ports"):
            try:
                ports = parse_ports(cfg["filter_ports"])
            except InputError as e:
                ui.warn(f"Port filtresi yok sayıldı: {e}")
        services = [s.strip() for s in cfg.get("filter_services", "").split(",") if s.strip()]
        return cls(cfg.get("show_all", False), ports, services, cfg.get("min_risk", ""))

    def active(self):
        return bool(self.ports or self.services or self.min_risk)

    def keep(self, entry):
        if not self.show_all and entry["state"] not in ("open", "no-response"):
            return False
        if self.ports and entry["port"] not in self.ports:
            return False
        if self.services and not any(s in entry["service"].lower() for s in self.services):
            return False
        if self.min_risk:
            risk = risk_for(entry["proto"], entry["port"])
            if entry["state"] != "open" or not risk or RISK_ORDER[risk[0]] < RISK_ORDER[self.min_risk]:
                return False
        return True


def apply(scan, flt):
    result = copy.deepcopy(scan)
    hosts = []
    for host in result["hosts"]:
        host["ports"] = [p for p in host["ports"] if flt.keep(p)]
        if flt.active() and not host["ports"] and result["scan"]["type"] != "discover":
            continue
        hosts.append(host)
    result["hosts"] = hosts
    return result
