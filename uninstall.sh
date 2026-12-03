#!/usr/bin/env bash
# Kullanım: sudo bash uninstall.sh
set -e

if [ "$EUID" -ne 0 ]; then
  echo "[!] sudo ile çalıştır: sudo bash uninstall.sh"
  exit 1
fi

rm -f /usr/local/bin/minimap
rm -rf /opt/minimap
echo "[+] MiniMap kaldırıldı. Raporların ~/minimap_raporlar klasöründe duruyor."
