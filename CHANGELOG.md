# Değişiklikler

## 1.2.0
- Kod modüllere bölündü (`minimaplib/`): tarama, keşif, servis analizi, rapor, geçmiş, menü, CLI ayrı dosyalarda.
- Komut satırı modu (`argparse`): `--target`, `--ports`, `--mode`, `--output`, `--json`, filtreler. Argümansız çalışınca menü açılır.
- Hata yönetimi: ağ erişimi yok, soket sınırı, izin hatası, bozuk rapor ve ayar dosyası için net mesajlar. Ctrl+C ile kesilen tarama kısmi sonuç verir.
- UDP: cevap gelmeyen port artık "yanıtsız" olarak etiketlenir ("açık" değildir). Tarama sonunda hız/timeout özeti ve uyarılar gösterilir.
- MAC üretici (OUI) eşleştirme. Tam liste için `--update-oui`.
- HTTP zenginleştirme: durum kodu, Server, X-Powered-By, Location ve sayfa başlığı.
- Rapor karşılaştırma: yeni açılan/kapanan portlar, ağa yeni giren cihazlar, servis değişiklikleri.
- Filtreler: sadece açık portlar (varsayılan), port, servis ve risk seviyesi filtresi.
- JSON rapor şeması v2 (`docs/SCHEMA.md`). v1.0/1.1 raporları otomatik okunur.
- Ayarlar `~/.minimap/config.json` dosyasında saklanır.
- Özel ağ dışındaki hedeflerde onay sorulur (`--yes` ile atlanır).
- Kurulum betiği: `sudo bash install.sh`.
