import html
import re
import socket
import ssl

from .data import HTTP_NAMES, HTTP_PORTS, HTTPS_PORTS, TLS_PORTS
from .netutil import clean_text


def _header(head, name):
    m = re.search(rf"^{name}:[ \t]*(.+)$", head, re.I | re.M)
    return clean_text(m.group(1), 60) if m else ""


def parse_http(text):
    if not re.match(r"HTTP/\d", text):
        return None
    head = text.split("\r\n\r\n", 1)[0]
    status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", head)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return {
        "status": int(status.group(1)) if status else None,
        "server": _header(head, "server"),
        "powered_by": _header(head, "x-powered-by"),
        "location": _header(head, "location"),
        "title": clean_text(html.unescape(title.group(1)), 50) if title else "",
    }


def _http_request(sock, host):
    request = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: MiniMap/1.2\r\nAccept: */*\r\n\r\n"
    data = b""
    try:
        sock.settimeout(2.0)
        sock.sendall(request.encode())
        while len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    return data.decode(errors="ignore")


def _banner(sock):
    try:
        sock.settimeout(1.5)
        data = sock.recv(1024)
    except OSError:
        return ""
    if not data.strip():
        return ""
    return clean_text(data.decode(errors="ignore").splitlines()[0])


def identify(ip, port, timeout):
    result = {"banner": "", "http": None, "tls": None}
    try:
        raw = socket.create_connection((ip, port), timeout=max(timeout, 2.0))
    except OSError:
        return result
    sock = raw
    try:
        if port in TLS_PORTS:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(raw)
                result["tls"] = sock.version() or "TLS"
            except (ssl.SSLError, OSError):
                result["banner"] = "TLS el sıkışması başarısız"
                return result
        if port in HTTP_PORTS or port in HTTPS_PORTS:
            text = _http_request(sock, ip)
            result["http"] = parse_http(text)
            if not result["http"] and text.strip():
                result["banner"] = clean_text(text.splitlines()[0])
        else:
            result["banner"] = _banner(sock)
            if not result["banner"]:
                text = _http_request(sock, ip)
                result["http"] = parse_http(text)
                if not result["http"] and text.strip():
                    result["banner"] = clean_text(text.splitlines()[0])
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


BANNER_HINTS = (
    ("ssh-", "ssh"), ("rfb ", "vnc"), ("esmtp", "smtp"), ("smtp", "smtp"),
    ("ftp", "ftp"), ("imap", "imap"), ("pop3", "pop3"), ("mysql", "mysql"),
)


def refine(service, entry):
    if entry.get("http"):
        if service in HTTP_NAMES:
            return service
        return "https" if entry.get("tls") else "http"
    banner = (entry.get("banner") or "").lower()
    for key, name in BANNER_HINTS:
        if key in banner:
            return service if service.startswith(name) else name
    return service
