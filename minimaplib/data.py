import socket

TOP_PORTS = tuple(sorted({
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 5985, 6000, 6001,
    6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090,
    9100, 9200, 9999, 10000, 27017, 32768, 49152, 49153, 49154, 49155,
    49156, 49157,
}))

UDP_PORTS = (53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1900, 4500, 5353)

TCP_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 81: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 514: "syslog", 515: "printer",
    548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps",
    873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 3000: "http-alt", 3128: "squid",
    3306: "mysql", 3389: "rdp", 5000: "http-alt", 5060: "sip", 5357: "wsdapi",
    5432: "postgresql", 5900: "vnc", 5985: "winrm", 6379: "redis",
    7070: "http-alt", 8000: "http-alt", 8008: "http-alt", 8009: "ajp13",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9100: "jetdirect", 9200: "elasticsearch",
    10000: "webmin", 27017: "mongodb",
}

UDP_SERVICES = {
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 123: "ntp",
    137: "netbios-ns", 138: "netbios-dgm", 161: "snmp", 162: "snmptrap",
    500: "isakmp", 514: "syslog", 520: "rip", 1900: "upnp", 4500: "ipsec-nat",
    5353: "mdns",
}

HTTP_PORTS = {80, 81, 591, 3000, 5000, 7070, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000}
HTTPS_PORTS = {443, 8443}
TLS_PORTS = HTTPS_PORTS | {465, 636, 990, 993, 995}
HTTP_NAMES = {"http", "https", "http-alt", "http-proxy", "https-alt"}

RISK_ORDER = {"bilgi": 0, "dusuk": 1, "orta": 2, "yuksek": 3}
RISK_LABEL = {"bilgi": "BİLGİ", "dusuk": "DÜŞÜK", "orta": "ORTA", "yuksek": "YÜKSEK"}
RISK_STYLE = {"bilgi": "gray", "dusuk": "cyan", "orta": "yellow", "yuksek": "red"}

RISK = {
    ("tcp", 21): ("orta", "FTP şifresiz çalışır, parolalar açık gider. SFTP ya da FTPS kullan."),
    ("tcp", 22): ("bilgi", "SSH açık. Parola yerine anahtarla giriş daha güvenli."),
    ("tcp", 23): ("yuksek", "Telnet tamamen şifresiz. Kapat, yerine SSH kullan."),
    ("tcp", 25): ("dusuk", "SMTP açık. Açık röle (open relay) olmadığından emin ol."),
    ("tcp", 80): ("dusuk", "Şifresiz HTTP. Mümkünse HTTPS'e yönlendir."),
    ("tcp", 135): ("orta", "Windows RPC. İnternete açık olmamalı."),
    ("tcp", 139): ("orta", "NetBIOS. Yerel ağ dışına açık olmamalı."),
    ("tcp", 445): ("yuksek", "SMB internete açık olmamalı (WannaCry bu porttan yayıldı)."),
    ("tcp", 1433): ("yuksek", "MSSQL veritabanı dışarıya açık olmamalı."),
    ("tcp", 3306): ("yuksek", "MySQL veritabanı dışarıya açık olmamalı."),
    ("tcp", 3389): ("yuksek", "RDP açık. Kaba kuvvet saldırılarının hedefi olur, VPN arkasına al."),
    ("tcp", 5432): ("yuksek", "PostgreSQL dışarıya açık olmamalı."),
    ("tcp", 5900): ("orta", "VNC açık. Güçlü parola kullan, tünel üzerinden bağlan."),
    ("tcp", 5985): ("orta", "WinRM uzaktan yönetim portu."),
    ("tcp", 6379): ("yuksek", "Redis çoğu zaman parolasız gelir. Dışarıya açma."),
    ("tcp", 9200): ("yuksek", "Elasticsearch çoğu zaman parolasız gelir. Dışarıya açma."),
    ("tcp", 27017): ("yuksek", "MongoDB dışarıya açık olmamalı."),
    ("udp", 53): ("dusuk", "DNS cevap veriyor. Dışarıya açık özyinelemeli çözücü olmamalı."),
    ("udp", 69): ("orta", "TFTP kimlik doğrulaması yapmaz."),
    ("udp", 123): ("dusuk", "NTP cevap veriyor. Yanlış ayarlıysa DDoS yansıtmada kullanılabilir."),
    ("udp", 137): ("orta", "NetBIOS ad sorgusuna cevap veriyor, ağ bilgisi sızdırabilir."),
    ("udp", 161): ("orta", "SNMP cevap veriyor. 'public' gibi varsayılan community adını değiştir."),
    ("udp", 1900): ("orta", "UPnP açık. Modemde kapatmak daha güvenli."),
}


def risk_for(proto, port):
    return RISK.get((proto, port))


def service_name(port, proto="tcp"):
    table = TCP_SERVICES if proto == "tcp" else UDP_SERVICES
    if port in table:
        return table[port]
    try:
        return socket.getservbyport(port, proto)
    except (OSError, OverflowError):
        return "bilinmiyor"


def _dns_query(name, qtype):
    packet = b"\x4d\x4d\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.strip(".").split("."):
        if label:
            packet += bytes([len(label)]) + label.encode()
    return packet + b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"


UDP_PAYLOADS = {
    53: _dns_query(".", 2),
    5353: _dns_query("_services._dns-sd._udp.local", 12),
    123: b"\x1b" + b"\x00" * 47,
    137: (b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20"
          b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),
    161: bytes.fromhex(
        "30 26 02 01 00 04 06 70 75 62 6c 69 63 a0 19 02 01 01 02 01 00 "
        "02 01 00 30 0e 30 0c 06 08 2b 06 01 02 01 01 01 00 05 00"
    ),
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
           b"MAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n"),
}
