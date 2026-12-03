#!/usr/bin/env bash
# Kullanım: sudo bash install.sh
set -e

if [ "$EUID" -ne 0 ]; then
  echo "[!] sudo ile çalıştır: sudo bash install.sh"
  exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  apt-get install -y python3
fi

apt-get install -y iputils-ping traceroute >/dev/null 2>&1 || \
  echo "[!] ping/traceroute kurulamadı (internet yok olabilir), devam ediliyor."

echo "[*] MiniMap /opt/minimap klasörüne kopyalanıyor..."
rm -rf /opt/minimap
mkdir -p /opt/minimap
cp -r "$DIR/minimap.py" "$DIR/minimaplib" /opt/minimap/
find /opt/minimap -name __pycache__ -type d -prune -exec rm -rf {} +

echo "[*] 'minimap' komutu oluşturuluyor..."
rm -f /usr/local/bin/minimap
cat > /usr/local/bin/minimap <<'WRAP'
#!/bin/sh
exec python3 /opt/minimap/minimap.py "$@"
WRAP
chmod +x /usr/local/bin/minimap

echo "[+] Kurulum tamam. Normal kullanıcı olarak 'minimap' yazarak çalıştır (sudo ile değil)."
