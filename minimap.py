#!/usr/bin/env python3
r"""
 MiniMap - menülü ağ tarama aracı

 Çalıştırmak için:  python minimap.py
 Gereken tek şey Python 3.8+. Ek kütüphane gerekmez.

 UYARI: Sadece kendi cihazlarınızda deneyiniz başkasında denemeyin. Akıllı olun çocuklar başınız sonra ağrımasın...
"""

import sys

from minimaplib.cli import main

if __name__ == "__main__":
    sys.exit(main())
