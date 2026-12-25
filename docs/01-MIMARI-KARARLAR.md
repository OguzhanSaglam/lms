# 01 — Mimari Kararlar ve Referans Mimari

## 1. Tasarım ilkeleri

1. **Agent asla dinlemez.** Tüm bağlantılar agent'tan merkeze outbound açılır. Sunucu hiçbir endpoint'e inbound bağlantı başlatmaz. Bu, ManageEngine'in de temel desenidir ve NAT, VPN'siz uzaktan çalışma, evden çalışma senaryolarını çözer.
2. **Merkez karar verir, agent uygular.** Politika, zamanlama ve dağıtım kararları sunucuda; yürütme agent'ta. Agent çevrimdışı iken bile son politikasıyla çalışmaya devam eder.
3. **Paketler bir kez iner, şubede paylaşılır.** Büyük binary içerik (patch, yazılım paketi, OS imajı) merkezden şubeye tek kez akar; şube içi dağıtım LAN'dan olur.
4. **Her modül kendi verisinin sahibidir.** Servisler veritabanı paylaşmaz. Entegrasyon API ve event üzerinden olur.
5. **Log asla düşürülmez.** SIEM ingestion hattı kuyruk tabanlıdır; downstream yavaşlasa bile ingestion kabul etmeye devam eder.
6. **Kimlik tek kaynaktan gelir.** Kullanıcı ve cihaz kimliği merkezi Identity servisinden; AD/LDAP ve IdP'ler connector ile beslenir.

## 2. Ölçek varsayımları (1.000–2.000 cihaz)

| Kalem | Değer | Açıklama |
|---|---|---|
| Endpoint sayısı | 2.000 (Windows %70, macOS %15, Linux %10, mobil %5) | Tasarım tavanı 5.000'e yatay ölçeklenir |
| Şube sayısı | 1 merkez + 8 şube | Her şubede ≥15 cihaz için distribution node |
| Agent heartbeat | 90 dk refresh + jitter | 2.000 cihaz / 90 dk ≈ 0,37 istek/sn ortalama; tepe jitter ile dengelenir |
| Patch tarama | Haftalık tam, günlük artımlı | Tarama sonucu agent'ta cache'lenir |
| Yazılım dağıtımı | Aylık ~50 paket, ortalama 200 MB | Merkez→şube tek akış; şube içi LAN |
| SIEM log hacmi | 2.000 cihaz × ~300 MB/gün ham log ≈ 600 GB/gün ham | Parse+filtre sonrası hot storage'a ~%10–15 girer |
| Eşzamanlı admin oturumu | 50 | Konsol |
| Remote control oturumu | 30 eşzamanlı | WebSocket relay üzerinden |

## 3. Referans mimari (katmanlar)

```
┌─────────────────────────────────────────────────────────────────┐
│  YÖNETİM KONSOLU (Web, React SPA)  +  Mobil Admin App            │
└──────────────────────────────┬──────────────────────────────────┘
                               │ HTTPS (OIDC)
┌──────────────────────────────▼──────────────────────────────────┐
│  EDGE / GATEWAY KATMANI                                          │
│  API Gateway · WAF · Load Balancer · Agent Gateway (mTLS)        │
└──────────────────────────────┬──────────────────────────────────┘
┌──────────────────────────────▼──────────────────────────────────┐
│  UYGULAMA SERVİSLERİ (Kubernetes, her biri bağımsız deploy)      │
│  identity · itsm · asset-cmdb · endpoint-core · patch ·          │
│  software-deploy · remote · monitoring · siem · pam ·            │
│  vulnerability · edr · mdm · dex · dlp · reporting/analytics     │
└───────┬──────────────────┬──────────────────┬───────────────────┘
        │                  │                  │
┌───────▼───────┐  ┌───────▼───────┐  ┌───────▼───────────────────┐
│  VERİ KATMANI │  │  EVENT BUS    │  │  İÇERİK KATMANI           │
│  PostgreSQL   │  │  (Kafka)      │  │  Object Storage (S3 uyumlu)│
│  (servis başına)│  │  topic/partition│  │  Patch deposu, paketler │
│  Redis (cache)│  │               │  │  Distribution node cache  │
│  OpenSearch   │  │               │  │                           │
│  (SIEM hot)   │  │               │  │                           │
└───────────────┘  └───────────────┘  └───────────────────────────┘
                               ▲
┌──────────────────────────────┴──────────────────────────────────┐
│  ŞUBE KATMANI: Distribution Node (cache + relay + local probe)   │
│  ENDPOINT KATMANI: Agent (Win/macOS/Linux) · MDM profilleri      │
└─────────────────────────────────────────────────────────────────┘
```

Diyagramlar: `diagrams/` klasöründeki Mermaid kaynakları.

## 4. Mimari karar kayıtları (ADR)

### ADR-01: Agent iletişim modeli — pull + uzun ömürlü bildirim kanalı
**Karar:** Agent, 90 dakika refresh cycle ile pull yapar; ayrıca agent'ın açtığı tek bir WebSocket (veya gRPC stream) bağlantısı üzerinden sunucu "şimdi yenile" bildirimi gönderebilir. Sunucu agent'a TCP bağlantısı açmaz.
**Gerekçe:** ManageEngine deseni (8027 notification portu) ile uyumlu; firewall dostu. Tamamen pull olsaydı on-demand remote control gecikmesi 90 dakikayı bulurdu. WebSocket outbound açıldığı için NAT sorunu yoktur.
**Sonuç:** Agent gateway'de sticky session veya Redis pub/sub ile doğru node'a yönlendirme gerekir. 2.000 agent WebSocket'i tek node bile taşır; yine de HA için en az 2 gateway replica.

### ADR-02: Kimlik doğrulama — mTLS + cihaz sertifikası
**Karar:** Her agent kurulumda benzersiz bir X.509 cihaz sertifikası alır (kurumsal CA'dan veya dahili CA'dan). Agent↔merkez iletişimi mTLS. Auth-token (ManageEngine deseni) yerine sertifika; token yalnızca ilk enrollment'ta tek kullanımlık enrollment kodu olarak kullanılır.
**Gerekçe:** Token URL'de taşınırsa loglara sızar; sertifika çalınması daha zordur, iptal (CRL/OCSP) destekler, rotation yapılabilir.
**Sonuç:** Dahili CA servisi (veya Vault PKI) gerekir. Offline cihazlarda sertifika süresi 1 yıl, yenileme agent tarafından sessiz yapılır.

### ADR-03: İçerik dağıtımı — merkez depo + şube cache
**Karar:** Patch/paket binary'leri merkezde object storage'da (S3 uyumlu) saklanır, içerik adresli (SHA-256 hash ile) tutulur. Şube distribution node'u gerekli içerikleri merkezden çeker ve LAN'dan sunar. Agent içerik hash'ini doğrular.
**Gerekçe:** ManageEngine Distribution Server deseninin modern hâli. Delta indirme ve peer-to-peer şube içi dağıtım faz 2'de eklenebilir.
**Sonuç:** Distribution node hafif bir servis + yerel disk cache (min. 500 GB). Merkez→şube trafiği tek akışa iner.

### ADR-04: Servis sınırları — modüler monolit değil, servis bazlı
**Karar:** Her yetenek alanı ayrı servis, kendi PostgreSQL veritabanı. Servisler arası iletişim REST/gRPC + Kafka event.
**Gerekçe:** 2.000 cihaz ölçeğinde monolit de çalışırdı; ancak SIEM (yüksek throughput) ile ITSM (düşük throughput) aynı ölçek profilinde değildir. Bağımsız ölçek ve deploy gerekir. Yönetim karmaşıklığını azaltmak için servis sayısı bilinçli olarak ~15'te tutulur (mikroservis patlaması yok).
**Alternatif reddedildi:** Tek monolit + modül klasörleri. SIEM ingestion'ı monolit içinde boğar.

### ADR-05: Veritabanı — PostgreSQL, servis başına ayrı DB
**Karar:** İlişkisel veri PostgreSQL 16. Servis başına ayrı database/schema. Redis cache ve agent gateway oturumları için. SIEM hot storage OpenSearch; cold storage object storage'da sıkıştırılmış+şifreli dosyalar.
**Gerekçe:** ManageEngine ürünleri de PostgreSQL kullanır (ADAudit, Log360). JSONB esnekliği envanter gibi yarı-yapısal veride işe yarar.

### ADR-06: Event bus — Kafka
**Karar:** Servisler arası asenkron iletişim ve SIEM pipeline Apache Kafka ile. Konular: `endpoint.inventory.updated`, `endpoint.health`, `patch.scan.completed`, `itsm.ticket.created`, `siem.alert.raised` vb.
**Gerekçe:** Log360'ın kuyruk motoru deseninin aynısı; ingestion ile analiz ayrışır, log düşmez.

### ADR-07: Deployment — Kubernetes (üretim), Docker Compose (küçük kurulum)
**Karar:** Üretim hedefi Kubernetes + Helm. 200 cihaz altı kurulumlar için aynı servislerin Docker Compose paketi.
**Gerekçe:** HA, yatay ölçek, rolling update. Compose paketi aynı image'ları kullanır.

### ADR-08: HA modeli — aktif/pasif DB failover, stateless servisler
**Karar:** Uygulama servisleri stateless, en az 2 replica. PostgreSQL: primary + synchronous standby (Patroni veya bulut yönetimli). Agent gateway ve SIEM ingestion en az 2 node. Object storage için S3 uyumlu servis (MinIO/Longhorn veya bulut S3).
**Gerekçe:** 2.000 cihazlı kurumda kesinti maliyeti yüksektir; ancak multi-region aktif-aktif bu ölçekte gerekmez. Bölgeler arası DR: günlük snapshot + object storage replication.

### ADR-09: Remote control — WebSocket relay, doğrudan bağlantı yok
**Karar:** Remote desktop oturumları merkez relay üzerinden WebRTC/WebSocket ile taşınır. Endpoint'e inbound port açılmaz. Oturumlar PAM politikasına tabidir: kayıt, onay (kullanıcı onayı veya önceden tanımlı sessiz mod politikası), zaman aşımı.
**Gerekçe:** Güvenlik ve denetlenebilirlik. ManageEngine Remote Access Plus da benzer relay modeli kullanır.

### ADR-10: Yazılım teknolojisi
**Karar:** Backend: Go (agent gateway, ingestion, agent) — bütün servisler, agent ve şube sunucusu Go; konsol React + TypeScript. Agent için Go: tek binary, cross-platform, düşük footprint.
**Not:** Dil seçimi ekip uzmanlığına göre değişebilir; servis sınırları ve sözleşmeler dilden bağımsızdır (`05-API-SOZLESMESI.md`).

### ADR-11: Tek ikili dosya, ayrı süreçler
**Karar:** Bütün servisler tek Go modülünde ve tek imajdadır; hangi servisin çalışacağını komut belirler (`lms patch`). Süreçler, veritabanları ve ölçekleme ayrıdır; servisler birbirinin tablosuna erişemez.
**Gerekçe:** ADR-04'teki sınırlar korunurken 20 ayrı imaj, sürüm ve bağımlılık ağacı yönetmek gerekmez. Bir servis ileride ayrı depoya taşınabilir.

### ADR-12: Olaylar transactional outbox ile yayımlanır
**Karar:** Olay ve denetim kaydı, iş verisiyle aynı veritabanı işleminde `outbox` tablosuna yazılır; ayrı bir döngü Kafka'ya gönderir. Tüketiciler olayı kimliğiyle ayıklar; 5 denemede işlenemeyen olay `dlq.<servis>` konusuna gider ve alarm üretir.
**Gerekçe:** Kafka kesintisinde işlem kaybı ya da denetimsiz işlem oluşmaz. Denetim yazılamazsa işlem de geri alınır.

### ADR-13: Agent görevleri tek kuyruktan geçer
**Karar:** Yama, yazılım, EDR ve PAM servisleri cihaza doğrudan görev vermez; `agent.task.requested` olayıyla endpoint-core'daki tek kuyruğa yazar.
**Gerekçe:** Teslim, süre aşımı ve iptal tek yerde yönetilir; agent tek uçtan görev alır.

### ADR-14: Cihaz anahtarı cihazda üretilir
**Karar:** Agent anahtarını kendisi üretir, sunucuya yalnızca CSR gönderir. Sertifika 1 yıl geçerlidir, 30 gün kala kendiliğinden yenilenir.
**Gerekçe:** Özel anahtar hiçbir zaman ağdan geçmez.

### ADR-15: Paketler varsayılan olarak agent-gateway üzerinden iner
**Karar:** `S3_PUBLIC_ENDPOINT` boşsa cihaz paketi süreli imzalı bağlantıyla agent-gateway'den indirir. Büyük kurulumda değişken doldurulur ve cihaz doğrudan nesne deposundan indirir.
**Gerekçe:** Nesne deposunu dışarı açmadan çalışır, açılacak port sayısı bire iner.

### ADR-16: Kapatılan hesap anında kesilir
**Karar:** Erişim token'ı 10 dakikalıktır; buna ek olarak kapatılan oturumun kimliği Redis'te iptal listesine alınır ve her istekte denetlenir.
**Gerekçe:** İşten ayrılan kişinin erişimi token süresinin dolmasını beklemez. Redis kesintisinde en kötü durum 10 dakikadır.

## 5. Bileşen yerleşimi özeti

| Bileşen | Merkez (HQ/DC) | Şube | Endpoint |
|---|---|---|---|
| API Gateway, servisler, DB, Kafka, OpenSearch | Evet (K8s) | Hayır | Hayır |
| Distribution node | (merkezde de cache) | Evet (≥15 cihaz) | Hayır |
| Agent | — | — | Evet |
| Monitoring probe (agentless SNMP/ICMP) | Evet | Evet (distribution node üzerinden) | Hayır |
| SIEM collector (agentless syslog/WMI/API) | Evet | Distribution node relay | Hayır |

Detay: `02-BILESENLER-SERVISLER.md`, `03-AGENT-TASARIMI.md`, `07-DEPLOYMENT-HA-SCALING.md`.
