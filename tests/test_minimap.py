import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from minimaplib import filters, history, netutil, oui, report, scanner
from minimaplib.errors import InputError


def fake_scan(ports, spec="1-10000", kind="custom", version="1.2.0"):
    host = {"ip": "10.0.0.5", "hostname": "", "mac": "", "vendor": "", "os": "", "ttl": None,
            "ports": [{"port": p, "proto": "tcp", "state": "open", "service": s, "reason": "",
                       "banner": "", "http": None, "tls": None} for p, s in ports],
            "summary": {}}
    scan = report.build_scan(kind, "10.0.0.5", "tcp", [host], __import__("datetime").datetime.now(), 1, spec, False, {})
    scan["version"] = version
    return scan


class ParseTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(netutil.parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])
        self.assertEqual(netutil.parse_ports("20-10"), list(range(10, 21)))
        self.assertEqual(len(netutil.parse_ports("-")), 65535)
        for bad in ("", "abc", "0", "70000", "22,x"):
            with self.assertRaises(InputError):
                netutil.parse_ports(bad)

    def test_targets(self):
        self.assertEqual(netutil.parse_targets("127.0.0.1"), ["127.0.0.1"])
        self.assertEqual(len(netutil.parse_targets("192.168.1.0/24")), 254)
        self.assertEqual(netutil.parse_targets("10.0.0.5-7"), ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
        for bad in ("", "300.1.1.1", "10.0.0.0/8", "::1", "10.0.0.9-300"):
            with self.assertRaises(InputError):
                netutil.parse_targets(bad)

    def test_private(self):
        self.assertTrue(netutil.is_private("192.168.1.1"))
        self.assertFalse(netutil.is_private("8.8.8.8"))


class OuiTests(unittest.TestCase):
    def test_vendor(self):
        self.assertEqual(oui.vendor("08:00:27:aa:bb:cc"), "VirtualBox")
        self.assertEqual(oui.vendor("B8-27-EB-00-00-01"), "Raspberry Pi")
        self.assertIn("Rastgele", oui.vendor("da:a1:19:00:00:01"))
        self.assertEqual(oui.vendor("00:11:22:33:44:55"), "")
        self.assertEqual(oui.vendor("zz"), "")


class ReportTests(unittest.TestCase):
    def test_legacy_normalize(self):
        legacy = {"tur": "Hizli", "hedef": "1.2.3.4", "protokol": "udp", "tarih": "2026-01-02 03:04:05",
                  "sure_sn": 2, "hostlar": [{"ip": "1.2.3.4", "ports": [
                      {"port": 53, "state": "open|filtered", "service": "dns", "info": ""}]}]}
        scan = report.normalize(legacy)
        self.assertEqual(scan["schema"], 2)
        self.assertEqual(scan["hosts"][0]["ports"][0]["state"], "no-response")
        with self.assertRaises(InputError):
            report.normalize({"x": 1})

    def test_compare(self):
        old = fake_scan([(22, "ssh"), (80, "http")])
        new = fake_scan([(22, "ssh"), (8080, "http-proxy")])
        diff = history.compare(old, new)
        ch = diff["changed"]["10.0.0.5"]
        self.assertEqual([k for k, *_ in ch["opened"]], [("tcp", 8080)])
        self.assertEqual([k for k, *_ in ch["closed"]], [("tcp", 80)])

    def test_compare_scope(self):
        old = fake_scan([(22, "ssh"), (5000, "http-alt")], spec="1-10000")
        new = fake_scan([(22, "ssh")], spec="1-100")
        diff = history.compare(old, new)
        self.assertEqual(diff["changed"], {})
        self.assertTrue(diff["notes"])

    def test_filter(self):
        scan = fake_scan([(22, "ssh"), (80, "http"), (3389, "rdp")])
        shown = filters.apply(scan, filters.Filter(services=["http"]))
        self.assertEqual([p["port"] for p in shown["hosts"][0]["ports"]], [80])
        shown = filters.apply(scan, filters.Filter(min_risk="yuksek"))
        self.assertEqual([p["port"] for p in shown["hosts"][0]["ports"]], [3389])


class ScannerTests(unittest.TestCase):
    def test_tcp_open_closed(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        open_port = srv.getsockname()[1]
        tmp = socket.socket()
        tmp.bind(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]
        tmp.close()
        results, interrupted, errors = scanner.scan_tcp("127.0.0.1", [open_port, closed_port], 10, 0.5)
        states = {r["port"]: r["state"] for r in results}
        srv.close()
        self.assertEqual(states[open_port], "open")
        self.assertEqual(states[closed_port], "closed")
        self.assertFalse(interrupted)

    def test_udp_no_response(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        results, _, _ = scanner.scan_udp("127.0.0.1", [port], 10, 0.4)
        srv.close()
        self.assertEqual(results[0]["state"], "no-response")


if __name__ == "__main__":
    unittest.main()
