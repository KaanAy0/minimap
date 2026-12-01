#!/usr/bin/env bash
# MiniMap kaldirma betigi. Kullanim: sudo ./uninstall.sh
set -e
rm -f /usr/local/bin/minimap
rm -rf /opt/minimap
echo "[+] MiniMap kaldirildi."
