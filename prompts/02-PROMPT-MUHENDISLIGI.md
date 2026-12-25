# Prompt Mühendisliği Notları

Bu paketteki promptların neden bu şekilde yazıldığını ve nasıl uyarlanacağını açıklar. Promptlar, kod üreten yapay zekâ asistanlarıyla (ör. Manus, Cursor, Copilot workspace, Claude Code) çalışmak için tasarlanmıştır.

## 1. Sistem promptunun yapısı

Sistem promptu (`00-SISTEM-PROMPTU.md`) dört katmandan oluşur:

1. **Rol ve kalite standardı:** Asistana "production kalitesi" beklentisi net söylenir. Bu, test ve hata yönetimini atlama eğilimini azaltır.
2. **Bağlam işaretçileri:** Asistanın okuması gereken dokümanlar listelenir. Kod asistanları çoğu zaman bağlamı kendiliğinden bulamaz; açık dosya listesi kritik önemdedir.
3. **Değiştirilemez kurallar:** Mimari kararların özüdür. Her kuralın gerekçesi ADR'lara bağlanır (`docs/01`). Kurallar sayılandırılır ki asistan ihlal durumunda hangi kurala takıldığını söyleyebilsin.
4. **Çalışma yöntemi ve çıktı formatı:** İş sırası (migration → model → servis → handler → event → test) ve istenen rapor biçimi, çıktının gözden geçirilebilir olmasını sağlar.

## 2. Görev promptlarının yapısı

Her görev promptu (P1–P17) şu kalıbı izler:

- **Doküman atfı:** "docs/02 §2.2'ye göre" ifadesi asistanı doğru kaynağa yönlendirir.
- **Tek sorumluluk:** Her prompt tek servis/tek bileşen ister. Büyük tek seferlik promptlar ("tüm sistemi yaz") tutarsız mimari üretir.
- **Kabul kriteri:** Son cümle ölçülebilir başarı koşuludur. Asistan kendini bu kritere göre test eder.

## 3. Uyarlama rehberi

| Durum | Yapılacak değişiklik |
|---|---|
| Ekip farklı dil kullanıyor (örn. .NET) | Sistem promptundaki teknoloji cümlesini değiştir; servis sınırları ve sözleşmeler aynı kalır |
| Bulut (Azure/AWS) hedefleniyor | `docs/07` §1 tablosundaki yönetimli servis karşılıklarını kullan; promptlara "yönetimli PostgreSQL/Kafka kullan" notu ekle |
| Küçük ölçek (<200 cihaz) | P12/P13'ü sadeleştir (tek node OpenSearch), P15'i ertele; mimari kararlar değişmez |
| Mevcut IdP (Okta vb.) | P2'deki OIDC sağlayıcı adını değiştir; sözleşme aynıdır |
| Agent dili Rust isteniyor | P5'te dil değişir; modül yapısı (`docs/03` §1) aynen uygulanır |

## 4. Sık hatalar ve karşı önlemler

- **Asistan monolit üretir:** Servis sınırlarını ve "kendi veritabanı" kuralını sistem promptunda tekrarla; her görev promptunda servisin adını ve doküman bölümünü ver.
- **Asistan inbound agent bağlantısı tasarlar:** Kural 1'i özellikle vurgula; kabul kriterine "sahte sertifika reddedilir" gibi negatif testi ekle.
- **Testler atlanır:** Her görev promptunun kabul kriterine test senaryosu yaz (P3, P9, P12'de örnekleri var).
- **Doküman güncellenmez:** Sistem promptundaki "her değişiklikte etkilenen dokümanı güncelle" maddesini kaldırma.

## 5. Promptları kullanma sırası

Önce `00-SISTEM-PROMPTU.md` ile oturumu aç, ardından P1'den başlayarak sırayla ilerle. Her faz sonunda (`docs/08-YOL-HARITASI.md`) pilot grup testini yapmadan sonraki faza geçme; promptlar bu sıraya göre yazılmıştır.
