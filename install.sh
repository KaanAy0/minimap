#!/usr/bin/env bash
# MiniMap kurulum betigi (Kali / Ubuntu / Debian)
# Kullanim: sudo ./install.sh
set -e

if [ "$EUID" -ne 0 ]; then
  echo "[!] Bu betigi sudo ile calistir: sudo ./install.sh"
  exit 1
fi

DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Gerekli araclar kontrol ediliyor..."
apt-get install -y python3 iputils-ping traceroute net-tools >/dev/null 2>&1 || \
  echo "[!] Bazi araclar kurulamadi (internet yok olabilir), devam ediliyor."

echo "[*] MiniMap /opt/minimap klasorune kopyalaniyor..."
mkdir -p /opt/minimap
cp "$DIR/minimap.py" /opt/minimap/minimap.py
chmod +x /opt/minimap/minimap.py

echo "[*] 'minimap' komutu olusturuluyor..."
ln -sf /opt/minimap/minimap.py /usr/local/bin/minimap

echo "[+] Kurulum tamam! Artik herhangi bir yerden 'minimap' yazarak calistirabilirsin."
