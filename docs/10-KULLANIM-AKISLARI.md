# 10 — Ana Kullanım Akışları

Bu doküman, sistemin günlük hayatta nasıl kullanıldığını uçtan uca senaryolarla anlatır. Her akışta aktörler, tetikleyici, sistem adımları ve sonuç belirtilir.

## Akış 1 — Yeni cihazın kuruma katılması (onboarding)

1. **Lojistik/IT:** Cihaz varlık kaydına eklenir (`asset-service`), kullanıcı atanır.
2. **Teknisyen:** Konsoldan enrollment kodu üretir (cihaza özel, 24 saat geçerli).
3. **Kullanıcı/tek teknisyen:** Agent paketini kurar; agent enrollment koduyla sunucuya bağlanır, cihaz sertifikasını alır.
4. **Sistem:** Cihaz kaydı oluşur, ilk envanter alınır, site/grup kurallarına göre politikalar atanır (agent 90 dk beklemeden ilk refresh'te politikaları çeker).
5. **Sistem:** Varlık kaydı cihaz kaydıyla eşleşir; gerekirse "kurulum tamamlandı" bildirimi teknisyene gider.

## Akış 2 — Aylık patch döngüsü

1. **Sistem:** Patch kataloğu vendor feed'lerinden güncellenir (günlük senkron).
2. **Yönetici:** Tarama görevini tüm filoya planlar. Agent'lar yerel katalog snapshot'ı ile tarar, eksik listesini gönderir.
3. **Sistem:** Uyumluluk raporu çıkar; kritik (CVSS ≥ 9 veya aktif exploit) patch'ler kırmızı işaretlenir.
4. **Yönetici:** Dağıtımı dalgalar hâlinde başlatır: pilot (%5, 1 gün bekleme) → %25 → %100. Her dalgada maintenance window ve reboot politikası uygulanır.
5. **Agent:** İçeriği şube distribution node'undan (yoksa merkezden) indirir, hash doğrular, sessiz kurar, reboot'u zamanlar, sonucu raporlar.
6. **Sistem:** Başarısız cihazlar listelenir; yönetici başarısızlara yeniden deneme veya uzaktan inceleme yapar. Döngü %95+ uyumlulukla kapanır; kalanlar raporlanır.

## Akış 3 — Yazılım dağıtımı (ör. yeni tarayıcı sürümü)

1. **Yönetici:** Paketi yükler (MSI + sessiz parametreler + tespit kuralı). Sistem paketi malware taramasından geçirir, hash'ler, object storage'a yazar.
2. **Yönetici:** Dağıtım görevi oluşturur: hedef grup ("Tüm Windows 11"), zaman penceresi (mesai dışı), kullanıcı bildirimi açık.
3. **Sistem:** İçerik distribution node'lara replike edilir (dağıtım saatinden önce).
4. **Agent:** Görevi alır, içeriği LAN'dan indirir, kurulumu maintenance window'da çalıştırır, sonucu raporlar.
5. **Yönetici:** Konsoldan başarı oranını izler; başarısız cihazlarda logları görüntüler.

## Akış 4 — Kullanıcı destek talebi ve uzaktan çözüm

1. **Kullanıcı:** Self-servis portaldan ticket açar ("Outlook açılmıyor"); sistem cihazını ve oturum bilgisini otomatik ekler.
2. **Sistem:** Otomasyon kuralı ticket'ı Outlook destek grubuna atar, SLA başlatır.
3. **Teknisyen:** Ticket'tan cihaz detayına gider, DEX verisinde son donmaları görür. Uzaktan oturum başlatır.
4. **Kullanıcı:** Ekranında onay penceresi görür, onaylar. Oturum PAM politikasına göre kaydedilir.
5. **Teknisyen:** Sorunu çözer (örn. bozuk profili onarır), oturumu kapatır, ticket'ı çözer. Kayıt denetimde saklanır.

## Akış 5 — Güvenlik olayı (brute-force) tespiti ve müdahale

1. **Sistem (SIEM):** Loglar içinde aynı IP'den 5 dakikada 50 başarısız oturum + 1 başarılı oturum korelasyon kuralına takılır.
2. **Sistem:** Risk skoru hesaplanır (kullanıcı ayrıcalıklıysa skor yükselir), incident workbench'te açılır; ITSM köprüsüyle yüksek öncelikli ticket oluşturulur.
3. **SOC analisti:** Incident'tan ilgili kullanıcının diğer aktivitelerini ve cihazını inceler.
4. **Analist:** Gerekirse PAM üzerinden hesap kilitletir; EDR containment komutu ile cihazı ağdan izole eder (agent komutu alır).
5. **Sistem:** Olay adımları audit'e yazılır; olay sonrası cihazın uyumluluk durumu politikaya göre yeniden değerlendirilir.

## Akış 6 — Şube kurulumu ve bant genişliği yönetimi

1. **Yönetici:** Yeni şube tanımlar; şubede 25 cihaz olduğunu belirtir.
2. **Sistem:** Distribution node kurulum paketi üretir; şube sorumlusu tek tıkla kurar (enrollment otomatik).
3. **Sistem:** Node, merkezden içerik replikasyonuna başlar (patch/paketler mesai dışı saatlere planlanır).
4. **Agent'lar:** Şubedeki cihazlar enrollment'ta bu node'u atama olarak alır; içerikleri LAN'dan indirir.
5. **Yönetici:** Konsoldan şubenin WAN trafiğinin düştüğünü doğrular (merkez→şube tek akış).

## Akış 7 — Ayrıcalıklı erişim (PAM)

1. **Yönetici:** Sunucu yerel admin parolasına ihtiyaç duyar; PAM kasasından oturum ister.
2. **Sistem:** Politika gereği onaycıya istek düşer; onaylanırsa parola geçici olarak teslim edilir (veya LAPS ile cihazda üretilir).
3. **Sistem:** Oturum kaydedilir; parola kullanımı biter bitmez rotasyon zamanlanır.
4. **Denetçi:** Oturum kaydını ve erişim gerekçesini audit üzerinden inceler.

## Akış 8 — Cihaz emekliliği (offboarding)

1. **Yönetici:** Konsoldan cihazı "emekli" işaretler.
2. **Sistem:** Agent'a son komut gider: politika kaldırma, (mobilse) kurumsal veriyi silme, sertifika iptali.
3. **Sistem:** Varlık kaydı güncellenir, lisanslar serbest kalır, cihaz envanterden düşer ama geçmiş kayıtları denetim için saklanır.
