# MiniMap

Python ile yazılmış, menülü ve kullanımı kolay bir ağ tarama aracı. nmap'ten ilham alındı.
Ek kütüphane gerektirmez; Windows ve Linux'ta (Kali dahil) çalışır.

> ⚠️ **Yasal uyarı:** Bu araç eğitim ve kendi ağını denetleme amaçlıdır.
> Sadece sana ait ya da tarama izni aldığın sistemlerde kullan.
> İzinsiz tarama birçok ülkede suçtur. Sorumluluk kullanıcıya aittir.

## Özellikler

| # | Özellik | Açıklama |
|---|---|---|
| 1 | Hızlı tarama | En yaygın ~110 TCP port |
| 2 | Özel port taraması | `22,80,443`, `1-1024` veya `-` (hepsi) |
| 3 | Tam tarama | 65535 port + servis tespiti |
| 4 | Ağ keşfi | Ağdaki cihazları bulur (ping + TCP), MAC adresi ve OS tahmini |
| 5 | Detaylı tarama | Servis/versiyon, HTTP başlığı, TLS, OS tahmini |
| 6 | UDP taraması | DNS, NTP, SNMP, NetBIOS, UPnP probları |
| 7 | Traceroute | Hedefe giden yolu gösterir |
| 8 | Ağ bilgilerim | Yerel IP, ağ aralığı, dış IP |
| 9 | Rapor | TXT / JSON / HTML olarak kaydet |
| 10 | Eski raporlar | Kaydedilen raporları listele, aç, sil |
| 11 | Ayarlar | Thread, timeout, hız profilleri |

**Ekstralar:** açık portlar için risk seviyeli güvenlik notları, renkli çıktı, ilerleme çubuğu,
Ctrl+C ile taramayı durdurup sonuçları görme, standart dışı portlarda servis tanıma.

## Kurulum

### Windows
```powershell
git clone https://github.com/KaanAy0/minimap.git
cd minimap
python minimap.py
```

### Kali Linux / Ubuntu / Debian
```bash
git clone https://github.com/KaanAy0/minimap.git
cd minimap
sudo ./install.sh
minimap
```
Kaldırmak için: `sudo ./uninstall.sh`

Kurmadan denemek için: `python3 minimap.py`

## Ekran görüntüsü

```
  [ 1] Hizli tarama            en yaygin ~110 port
  [ 4] Ag kesfi                agdaki tum cihazlari bul
  [ 5] Detayli tarama          servis + versiyon + OS + guvenlik

  PORT        DURUM          SERVIS          BILGI
  22/tcp      open           ssh             SSH-2.0-OpenSSH_8.9p1 Ubuntu
  80/tcp      open           http            nginx/1.18.0 | Baslik: Router Login

  Guvenlik notlari:
   [DUSUK] 80: Sifresiz HTTP. Mumkunse HTTPS'e yonlendir.
```

Raporlar kullanıcı klasöründeki `minimap_raporlar` klasörüne kaydedilir.

## Nasıl çalışır?

- **TCP tarama:** TCP connect yöntemi (nmap `-sT`). Yönetici yetkisi gerekmez.
- **Servis tespiti:** Açık porta bağlanıp banner okur, HTTP/HTTPS isteği gönderir.
- **OS tahmini:** Ping TTL değeri + açık portlar + servis bilgisi.
- **UDP:** Servise özel paket gönderir; cevap = açık, ICMP unreachable = kapalı.

## Yol haritası

- [ ] SYN tarama (scapy ile)
- [ ] MAC adresinden üretici tespiti
- [ ] Komut satırı argümanları (menüsüz mod)
- [ ] Daha fazla servis imzası

## Lisans

MIT
