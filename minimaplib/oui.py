import re
import urllib.request

from . import config

BUILTIN = {
    "000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C14": "VMware",
    "080027": "VirtualBox", "00155D": "Microsoft Hyper-V", "525400": "QEMU/KVM",
    "00163E": "Xen", "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "D83ADD": "Raspberry Pi", "28CDC1": "Raspberry Pi",
    "2CCF67": "Raspberry Pi", "240AC4": "Espressif", "246F28": "Espressif",
    "30AEA4": "Espressif", "840D8E": "Espressif", "3C71BF": "Espressif",
    "7C9EBD": "Espressif", "A4CF12": "Espressif", "10521C": "Espressif",
    "00000C": "Cisco", "000393": "Apple", "000A27": "Apple", "000A95": "Apple",
    "001CB3": "Apple", "001EC2": "Apple", "001B21": "Intel",
}

IEEE_URL = "https://standards-oui.ieee.org/oui/oui.txt"
_table = None


def oui_file():
    return config.config_path().parent / "oui.txt"


def _load():
    global _table
    if _table is not None:
        return _table
    table = dict(BUILTIN)
    try:
        with open(oui_file(), encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.match(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", line)
                if m:
                    table["".join(m.group(1, 2, 3)).upper()] = m.group(4).strip()
    except OSError:
        pass
    _table = table
    return table


def vendor(mac):
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(digits) < 6:
        return ""
    name = _load().get(digits[:6])
    if name:
        return name
    if int(digits[:2], 16) & 2:
        return "Rastgele/yerel MAC (telefonlarda gizlilik özelliği olabilir)"
    return ""


def table_size():
    return len(_load())


def update():
    global _table
    request = urllib.request.Request(IEEE_URL, headers={"User-Agent": "MiniMap/1.2"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read()
    path = oui_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    _table = None
    return table_size()
