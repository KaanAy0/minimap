# JSON rapor şeması (v2)

```json
{
  "schema": 2,
  "tool": "minimap",
  "version": "1.2.0",
  "scan": {
    "type": "quick | detailed | custom | full | udp | discover",
    "target": "192.168.1.10",
    "protocol": "tcp | udp",
    "started": "2026-12-03T13:40:35",
    "duration_sec": 2.13,
    "ports_spec": "top | 1-1024 | 22,80 | null",
    "partial": false,
    "performance": {"threads": 300, "timeout": 0.8, "hosts_scanned": 1, "ports_scanned": 107, "ports_per_sec": 3280, "errors": 0}
  },
  "hosts": [
    {
      "ip": "192.168.1.10",
      "hostname": "",
      "mac": "aa:bb:cc:dd:ee:ff",
      "vendor": "Raspberry Pi",
      "os": "Linux/Android/macOS/iOS (TTL=64)",
      "ttl": 64,
      "summary": {"scanned": 107, "open": 2, "closed": 105, "filtered": 0, "no_response": 0},
      "ports": [
        {
          "port": 80, "proto": "tcp", "state": "open", "service": "http", "reason": "syn-ack",
          "banner": "", "tls": null,
          "http": {"status": 200, "server": "nginx", "powered_by": "", "location": "", "title": "Router"}
        }
      ]
    }
  ]
}
```

`state` değerleri: `open`, `closed`, `filtered`, `no-response` (sadece UDP: cevap gelmedi, açık olabilir ya da olmayabilir).

`ports` listesinde varsayılan olarak sadece `open` ve `no-response` portlar bulunur. Kapalı/filtreli portlar için `--all` kullan; sayıları her durumda `summary` içindedir.
JSON dosyası filtrelerden etkilenmez, her zaman tamdır. TXT ve HTML çıktısı aktif filtreleri uygular.
