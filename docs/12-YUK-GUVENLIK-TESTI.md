# 12 — Yük ve Güvenlik Testi Raporu (P17)

Tarih: 25 Aralık 2026. Ortam: 2 çekirdek, 8 GB bellekli tek sanal makine; yük üreteci, bütün servisler, PostgreSQL ve Redis **aynı** makinedeydi. Kafka süreç içi taklitti. Sonuçlar üst sınır değil, bu küçük makinede görülen değerlerdir.

## 1. Yük

### 2.000 cihaz (`lms-load -n 2000 -every 60s -for 4m`)

Gerçek kullanımda cihaz 90 dakikada bir bağlanır; testte dakikada bir, yani 90 kat sık bağlandı.

| İstek | Adet | p50 | p95 | p99 |
|---|---|---|---|---|
| Yenileme (heartbeat) | 10.024 | 2,8 ms | 15,7 ms | 27,6 ms |
| Envanter (63 yazılım) | 1.992 | 4,7 ms | 14,3 ms | 22,1 ms |
| Politika | 1.992 | 2,9 ms | 9,8 ms | 14,9 ms |
| Kayıt | 1.992 | 65 ms | 168 ms | sınıra takılanlar bekledi |

- 2.000 cihazdan 8'i kayıtta istek sınırına takılıp vazgeçti. Bunun üzerine agent'ın yeniden deneme sayısı 10'dan 40'a çıkarıldı; bu değişiklikten sonra 2.000'lik test yinelenmedi.
- Sunucu süreci (20 servis birlikte) 520 MB bellek kullandı.

### Log alımı (HTTP girişi, ~400 baytlık kayıtlar)

| Hedef | Gerçekleşen | Günlük karşılığı | p95 | Hata |
|---|---|---|---|---|
| 5.000/sn | 4.999/sn | 173 GB | 8,7 ms | 0 |
| 16.000/sn | 15.987/sn | 552 GB | 18 ms | 0 |
| 40.000/sn | 39.916/sn | 1.379 GB | 90 ms | 0 |

Bu değerler yalnızca **alımı** gösterir. 600 GB/gün hedefi gerçek Kafka diski ve OpenSearch indekslemesiyle ayrıca sınanmalıdır; darboğaz orada beklenir.

### 30 eşzamanlı uzak oturum

Oturum başına saniyede 10 kare (60 KB): bütün oturumlar tamamlandı, hiçbir oturum başkasının görüntüsünü almadı.

## 2. Güvenlik senaryoları (hepsi reddedildi, `internal/e2e`)

| Senaryo | Sonuç |
|---|---|
| Başka CA'dan sahte cihaz sertifikası, süresi dolmuş sertifika | Bağlantı reddedilir |
| Süresi dolmuş, kullanılmış ya da aynı anda iki kez kullanılan kayıt kodu | Tek kayıt geçer |
| Emekliye ayrılan cihazın eski sertifikası | İptal listesiyle reddedilir |
| Şube teknisyeninin başka şubenin cihazını görmesi ya da işlem yapması | 403/404 |
| Kendinde olmayan yetkiyi başkasına vermek | 403 |
| Paketin yolda değiştirilmesi | SHA-256 tutmaz, çalıştırılmaz |
| Zararlı paket, tarayıcının kapalı olması | Paket kabul edilmez |
| İmzasız ya da başka sürümün imzasını taşıyan agent güncellemesi | Kabul edilmez |
| Doğrulama kodunu ikinci kez kullanmak, parola denemek | Reddedilir, sınıra takılır |
| Çalınmış yenileme token'ı | Oturum kapanır, denetime yazılır |
| Kapatılan hesabın elindeki token | Saniyeler içinde geçersiz olur |
| Kullanıcı onayından önce ekran görüntüsü ya da tuş göndermek | İletilmez |
| Kendi erişim isteğini onaylamak (PAM) | 403 |
| Denetim kaydı yazılamadığında işlem yapmak | İşlem geri alınır |
| Denetim kaydını değiştirmek ya da silmek | Veritabanı engeller, zincir denetimi yakalar |

## 3. Testlerin bulduğu ve düzeltilen hatalar

- Ağdan yalıtma kuralı sözdizimi hatası yüzünden Linux'ta hiç uygulanmıyordu.
- Log girişi genel istek sınırına (dakikada 120) takılıyor, yoğun kaynaklar reddediliyordu.
- Hesabı kapatılan kişinin token'ı 10 dakika daha çalışıyordu.
- Bildirim kanalı kopukken istenen uzak oturum cihaza hiç ulaşmıyordu.
- Tek cihaza yapılan kurulum, yük yayma beklemesi yüzünden bir dakikaya kadar gecikiyordu.
- Özgün paketteki `init-databases.sh` kullanıcıyı veritabanından sonra açtığı için ilk kurulumda duruyordu; Kafka ayarında zorunlu iki satır eksikti.

## 4. Yineleme

```bash
go test -race ./...
go build -o lms-load ./cmd/lms-load
./lms-load -gateway https://agent.kurum.local:8443 -ca ca.pem -code KOD -n 2000 -for 10m
./lms-load -logs https://lms.kurum.local/api/v1/siem/ingest -token ANAHTAR -eps 16000 -for 10m
```

Yük üretecini yalnızca test kurulumuna karşı çalıştırın; oluşturduğu cihazlar kayıtlarda kalır.
