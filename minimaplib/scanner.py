import errno
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import ui
from .data import UDP_PAYLOADS, service_name
from .errors import ScanError
from .netutil import clean_text


def _codes(*names, extra=()):
    return {getattr(errno, n) for n in names if hasattr(errno, n)} | set(extra)


REFUSED = _codes("ECONNREFUSED", extra=(10061,))
UNREACHABLE = _codes("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN", extra=(10050, 10051, 10065))
NO_SOCKETS = _codes("EMFILE", "ENFILE", "ENOBUFS", extra=(10024, 10055))


class Tracker:
    def __init__(self):
        self.lock = threading.Lock()
        self.answered = 0
        self.unreachable = 0
        self.stop = threading.Event()
        self.aborted = False

    def record(self, kind):
        with self.lock:
            if kind == "answer":
                self.answered += 1
            elif kind == "unreachable":
                self.unreachable += 1
                if self.unreachable >= 25 and self.answered == 0:
                    self.aborted = True
                    self.stop.set()


def run_parallel(func, items, threads, tracker=None, label=""):
    tracker = tracker or Tracker()
    total = len(items)
    if not total:
        return [], False
    results = []
    done = 0
    step = max(1, total // 200)
    pool = ThreadPoolExecutor(max_workers=max(1, min(threads, total)))
    futures = [pool.submit(func, item) for item in items]
    interrupted = False
    try:
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res is not None:
                results.append(res)
            done += 1
            if done % step == 0 or done == total:
                ui.progress(done, total, label)
    except KeyboardInterrupt:
        interrupted = True
        tracker.stop.set()
        pool.shutdown(wait=False, cancel_futures=True)
    else:
        pool.shutdown(wait=True)
    ui.end_bar()
    if interrupted:
        ui.warn("Durduruldu, o ana kadarki sonuçlar gösteriliyor.")
    return results, interrupted


def make_entry(port, proto, state, reason, banner=""):
    return {
        "port": port, "proto": proto, "state": state, "service": service_name(port, proto),
        "reason": reason, "banner": banner, "http": None, "tls": None,
    }


def _tcp_probe(ip, port, timeout, tracker):
    if tracker.stop.is_set():
        return None
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        code = sock.connect_ex((ip, port))
    except socket.timeout:
        code = errno.ETIMEDOUT
    except OSError as e:
        code = e.errno or -1
    finally:
        sock.close()
    if code == 0:
        tracker.record("answer")
        return make_entry(port, "tcp", "open", "syn-ack")
    if code in REFUSED:
        tracker.record("answer")
        return make_entry(port, "tcp", "closed", "refused")
    if code in UNREACHABLE:
        tracker.record("unreachable")
        return make_entry(port, "tcp", "filtered", "unreachable")
    if code in NO_SOCKETS:
        return make_entry(port, "tcp", "error", "no-sockets")
    return make_entry(port, "tcp", "filtered", "timeout")


def _udp_probe(ip, port, timeout, tracker):
    if tracker.stop.is_set():
        return None
    payload = UDP_PAYLOADS.get(port, b"\x00")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return make_entry(port, "udp", "error", "no-sockets")
    try:
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(payload)
        data = sock.recv(2048)
        tracker.record("answer")
        return make_entry(port, "udp", "open", "reply", clean_text(data.decode(errors="ignore"), 50))
    except socket.timeout:
        return make_entry(port, "udp", "no-response", "timeout")
    except (ConnectionRefusedError, ConnectionResetError):
        tracker.record("answer")
        return make_entry(port, "udp", "closed", "icmp-unreachable")
    except OSError as e:
        if e.errno in UNREACHABLE:
            tracker.record("unreachable")
            return make_entry(port, "udp", "filtered", "unreachable")
        if e.errno in NO_SOCKETS:
            return make_entry(port, "udp", "error", "no-sockets")
        return make_entry(port, "udp", "no-response", "error")
    finally:
        sock.close()


def _scan(ip, ports, threads, timeout, probe, proto_name):
    tracker = Tracker()
    ui.info(f"{ip}: {len(ports)} {proto_name} portu taranıyor ({threads} thread, {timeout} sn timeout)")
    results, interrupted = run_parallel(
        lambda p: probe(ip, p, timeout, tracker), list(ports), threads, tracker, "port")
    if tracker.aborted:
        raise ScanError(
            f"{ip} adresine ulaşılamıyor (ağ yok ya da yönlendirme hatası). "
            "Bağlantını ve hedef adresi kontrol et.")
    retry = [r["port"] for r in results if r["state"] == "error"]
    if retry and not interrupted:
        ui.warn(f"{len(retry)} port soket sınırına takıldı, düşük hızla yeniden deneniyor.")
        results = [r for r in results if r["state"] != "error"]
        again, interrupted = run_parallel(
            lambda p: probe(ip, p, timeout, Tracker()), retry, max(10, threads // 10), None, "tekrar")
        results += again
    errors = sum(1 for r in results if r["state"] == "error")
    results = sorted((r for r in results if r["state"] != "error"), key=lambda r: r["port"])
    if errors:
        ui.warn(f"{errors} port işletim sistemi soket sınırı yüzünden taranamadı. Thread sayısını düşür.")
    return results, interrupted, errors


def scan_tcp(ip, ports, threads, timeout):
    return _scan(ip, ports, threads, timeout, _tcp_probe, "TCP")


def scan_udp(ip, ports, threads, timeout):
    return _scan(ip, ports, min(threads, 100), timeout, _udp_probe, "UDP")
