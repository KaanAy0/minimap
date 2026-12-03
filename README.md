# MiniMap

Python ile yazılmış, menülü ve komut satırından da kullanılabilen ağ tarama aracı.
Ek kütüphane gerektirmez; Windows ve Linux'ta (Kali dahil) çalışır.

> **UYARI:** Sadece kendi cihazlarınızda deneyiniz başkasında denemeyin. Akıllı olun çocuklar başınız sonra ağrımasın...
> İzinsiz tarama birçok ülkede suçtur. Sorumluluk kullanıcıya aittir.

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
sudo bash install.sh
minimap
```
Kaldırmak için: `sudo bash uninstall.sh`

`sudo ./install.sh` yerine `sudo bash install.sh` yazılır; GitHub'a tarayıcıdan yüklenen dosyalar çalıştırma iznini kaybeder.
Programı `sudo` ile değil normal kullanıcıyla çalıştır, raporlar kullanıcının klasörüne kaydedilsin.

## Menü
```bash
minimap
```
Hızlı / özel / tam / detaylı tarama, ağ keşfi, UDP, traceroute, ağ bilgileri, rapor kaydetme, eski raporlar, rapor karşılaştırma ve ayarlar.

## Komut satırı
```bash
minimap 192.168.1.1                              # hızlı tarama
minimap -t 192.168.1.1 -p 1-1024 -d              # port aralığı + servis tespiti
minimap -t 192.168.1.0/24 -m kesif               # ağdaki cihazlar (IP, MAC, üretici)
minimap -t 192.168.1.1 -m udp                    # UDP
minimap -t 192.168.1.1 -m detay -o rapor.html    # HTML rapor
minimap -t 192.168.1.1 --json > sonuc.json       # JSON çıktı
minimap -t 192.168.1.1 -m detay --filter-service http,ssh
minimap -t 192.168.1.1 -m detay --min-risk orta
minimap -t 192.168.1.1 -m detay --save           # rapor geçmişine kaydet
minimap --list-reports
minimap --compare 2 1                            # eski rapor 2 ile yeni rapor 1'i kıyasla
minimap --update-oui                             # tam MAC üretici listesini indir
minimap -h
```
Hedef biçimleri: `192.168.1.1`, `site.com`, `192.168.1.0/24`, `192.168.1.10-50`.
Özel ağ dışındaki hedeflerde onay sorulur; script içinde `--yes` ekle.

Çıkış kodları: `0` başarılı, `1` hata, `2` hatalı kullanım, `130` yarıda kesildi.

## Hız ve doğruluk
- **Thread** arttıkça tarama hızlanır ama modem/ağ cihazı zorlanır, cevaplar kaçabilir.
- **Timeout** kısaysa hızlıdır ama yavaş cevap veren portlar "filtreli" görünebilir. Uzak hedefte `--timeout 2` dene.
- Tarama sonunda kullanılan ayarlar, süre ve port/sn gösterilir; filtreli oranı yüksekse uyarı verilir.

## UDP hakkında
UDP'de cevap gelmemesi portun açık olduğu anlamına gelmez. MiniMap bu durumu **yanıtsız** olarak gösterir:
port açık ama sessiz olabilir, güvenlik duvarı engelliyor olabilir ya da kapalı port ICMP hız sınırına takılmış olabilir.
Sadece cevap alınan portlar **açık** sayılır.

## MAC üretici (OUI)
Küçük bir yerleşik liste vardır. `minimap --update-oui` IEEE'nin tam listesini `~/.minimap/oui.txt` dosyasına indirir.
Rastgele (yerel) MAC adresleri ayrıca belirtilir; telefonlar Wi-Fi gizliliği için bunu kullanır.

## Dosyalar
- Ayarlar: `~/.minimap/config.json`
- Raporlar: `~/minimap_raporlar/` (Windows: `C:\Users\KULLANICI\minimap_raporlar`)
- JSON şeması: [`docs/SCHEMA.md`](docs/SCHEMA.md)

## Testler
```bash
python -m unittest discover -s tests
```

## Lisans
MIT
