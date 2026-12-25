# 03 — Agent Tasarımı (Endpoint Agent)

Agent, her endpoint'te çalışan hafif ve dayanıklı bileşendir. ManageEngine agent'ının çalışma mantığını izler: sunucuya outbound bağlanır, periyodik refresh ile politika çeker, görevleri yerel kuyrukta yürütür, sonuçları raporlar.

## 1. Agent modülleri

```
agent/
├── main            # süreç başlatma, watchdog, config yükleme
├── enrollment      # ilk kayıt: enrollment kodu → cihaz sertifikası alma
├── transport       # mTLS HTTP istemcisi + WebSocket bildirim istemcisi
├── poller          # 90 dk refresh döngüsü (jitter'lı)
├── policy-engine   # politika alma, sürüm karşılaştırma, uygulama
├── task-runner     # görev kuyruğu: yazılım kurulum, patch, script, config
├── inventory       # donanım/yazılım/kullanıcı envanteri toplama
├── scanner         # patch ve zafiyet tarama (yerel katalog snapshot'ı ile)
├── content-client  # içerik indirme (distribution node veya merkez, hash doğrulama)
├── remote-agent    # remote control istemcisi (ekran paylaşımı, dosya transferi)
├── edr-sensor      # güvenlik telemetrisi (süreç/dosya/ağ olayları)
├── dex-collector   # performans telemetrisi
└── local-store     # SQLite: görev kuyruğu, bekleyen raporlar, politika cache
```

## 2. Yaşam döngüsü

### 2.1 Enrollment (kayıt)
1. Yönetici konsoldan tek kullanımlık enrollment kodu üretir (veya GPO/SCCM ile toplu dağıtımda kod MSI/GPO ile gömülür).
2. Agent ilk açılışta enrollment kodunu sunucuya gönderir; sunucu cihaz kaydı açar, dahili CA'dan X.509 cihaz sertifikası üretir (CN = device_id, SAN = hostname), sertifika + private key'i agent'a döndürür.
3. Agent sertifikayı yerel korumalı depoda saklar (Windows: Certificate Store / DPAPI; macOS: Keychain; Linux: dosya sistemi 0600 + mümkünse TPM).
4. Enrollment kodu tek kullanımlıktır ve kullanıldıktan sonra geçersizleşir.

### 2.2 Refresh döngüsü (90 dakika + jitter)
1. Agent `POST /agent/v1/refresh` çağırır (mTLS). Sunucu yanıtında: `next_poll_after` (jitter uygulanmış süre), yeni politika sürümleri, bekleyen görevler özeti, katalog snapshot sürümü.
2. Değişiklik varsa agent politika/görev detaylarını çeker (`GET /agent/v1/policies`, `GET /agent/v1/tasks/pending`).
3. Envanter değişmişse `POST /agent/v1/inventory` ile gönderir (tam envanter ilk seferde, sonra değişen alanlar).
4. Uyku modundan uyanma, ağ değişimi (SSID/IP değişikliği) veya WebSocket bildirimi refresh'i erken tetikler.

**Jitter:** 2.000 cihaz aynı anda poll etmesin diye her cihaza cihaz kimliğinden türetilen sabit jitter (±%20) + sunucunun dinamik `next_poll_after` önerisi uygulanır.

### 2.3 Bildirim kanalı (WebSocket)
- Agent, enrollment sonrası kalıcı bir WebSocket bağlantısı açar (`wss://agent-gateway/agent/v1/ws`, mTLS).
- Sunucu acil komut gönderebilir: "refresh yap", "remote session isteği geldi", "kritik patch'i şimdi tara".
- Bağlantı koparsa agent üstel backoff ile yeniden bağlanır; WebSocket yoksa 90 dk refresh yeterli kabul edilir (graceful degradation).
- 2.000 cihazda ~2.000 açık WebSocket; gateway node'ları arasında Redis pub/sub ile bildirim yayını.

### 2.4 Görev yürütme
- Görevler agent'ın SQLite kuyruğunda tutulur; cihaz kapanıp açılsa bile kaldığı yerden devam eder.
- Her görev: `id, type, payload_hash, state (queued→downloading→running→verifying→done/failed), retry_count, deadline`.
- Kurulum/patch görevlerinde: önce içerik indirilir (distribution node öncelikli), SHA-256 doğrulanır, sonra sessiz kurulum çalıştırılır, exit code + log raporlanır.
- Maintenance window dışında reboot gerektiren görevler ertelenir; kullanıcıya bildirim gösterilir (Windows: toast; macOS: notification).

### 2.5 İçerik indirme
1. Agent görevin içerik hash'lerini alır.
2. Önce atandığı distribution node'u dener (LAN); yoksa merkezden presigned URL ile indirir.
3. İndirme resumable'dır (HTTP Range); yarıda kalan indirme kaldığı yerden devam eder.
4. Hash uyuşmazsa içerik reddedilir, olay sunucuya raporlanır, görev başarısız sayılır ve yeniden kuyruğa girer (sınırlı retry).

### 2.6 Tarama (patch/zaptırma)
- Sunucu katalog snapshot'ını (hangi KB/paket hangi OS sürümünde eksik) periyodik olarak agent'a dağıtır; agent yerel taramayı (Windows: CBS/Windows Update Agent API; macOS: `softwareupdate` metadata; Linux: paket yöneticisi veritabanı) bu snapshot ile karşılaştırır.
- Tarama sonucu: eksik patch listesi + yüklü yazılım sürümleri. Agent sonucu sunucuya gönderir; sunucu compliance hesaplar.

### 2.7 Remote control
- Admin oturum başlatır → sunucu WebSocket üzerinden agent'a "remote isteği" bildirimi gönderir.
- Agent kullanıcıya onay penceresi gösterir (politikaya göre sessiz mod istisnaları: yalnızca IT teknisyen grubunun başlattığı ve kayıtlı oturumlar).
- Onay sonrası agent, relay sunucusuna WebSocket bağlantısı açar; ekran/WebRTC üzerinden taşınır. Dosya transferi ve chat aynı kanal üzerinden.
- Oturum PAM politikasına tabidir: süre limiti, kayıt, otomatik sonlandırma.

### 2.8 Dayanıklılık ve güvenlik
- **Watchdog:** Agent servis olarak çalışır; ana süreç çökerse servis yöneticisi (systemd/Windows SCM/launchd) yeniden başlatır.
- **Kendi kendini güncelleme:** Agent sürümü merkezden dağıtılır; güncelleme imzalı pakettir, hash+imza doğrulanır, atomik değiştirilir, başarısızsa eski sürüme dönülür.
- **Offline çalışma:** Ağ yokken agent son politikalarla çalışır, görev ve raporları yerel kuyrukta biriktirir, bağlantı gelince gönderir.
- **Kaynak sınırları:** CPU <%2 ortalama, bellek <150 MB, disk <500 MB (katalog snapshot dahil). Tarama ve envanter düşük öncelikli thread'lerde, pil tasarrufu modunda ertelenir.
- **Tamper koruması:** Agent ikili dosyaları ve sertifikası korumalıdır; kullanıcı servisi durduramaz (politika ile), kaldırma parola/PIN ile sınırlandırılabilir.

## 3. Platform farkları

| Konu | Windows | macOS | Linux |
|---|---|---|---|
| Servis | Windows Service (SYSTEM) | launchd daemon (root) | systemd (root) |
| Sertifika deposu | Local Machine store | Keychain (System) | `/etc/agent/certs` (0600) |
| Patch tarama | WUA API / CBS | `softwareupdate --list` + katalog | dpkg/rpm veritabanı |
| Yazılım kurulum | MSI/EXE sessiz parametreler | PKG/DMG | deb/rpm |
| Remote | RDP tabanlı veya ekran yakalama | ScreenCaptureKit | PipeWire/X11 |
| EDR sensör | ETW + minifilter (faz 2 sürücü) | EndpointSecurity framework | eBPF (faz 2) |

## 4. Agent API özeti (agent → sunucu)

| Endpoint | Metot | Açıklama |
|---|---|---|
| `/agent/v1/enroll` | POST | Enrollment kodu ile sertifika alma (tek seferlik) |
| `/agent/v1/refresh` | POST | Heartbeat + politika/görev kontrolü |
| `/agent/v1/inventory` | POST | Envanter gönderimi |
| `/agent/v1/policies` | GET | Politika detayları (sürüm bazlı) |
| `/agent/v1/tasks/pending` | GET | Bekleyen görevler |
| `/agent/v1/tasks/{id}/status` | POST | Görev durumu raporu |
| `/agent/v1/scan-results` | POST | Patch/zaptırma tarama sonucu |
| `/agent/v1/content/token` | POST | İçerik indirme için presigned URL alma |
| `/agent/v1/ws` | WS | Bildirim kanalı |
| `/agent/v1/telemetry` | POST | DEX/EDR telemetrisi (batch) |

Detaylı sözleşme: `05-API-SOZLESMESI.md`.

## 5. Distribution node ile ilişki

- Agent enrollment'ta veya refresh yanıtında atandığı distribution node adresini alır (şube + IP/VPN alt ağı eşlemesiyle).
- İçerik indirmede önce distribution node denenir; ulaşılamazsa merkez fallback.
- Durum raporları her zaman doğrudan merkez agent-gateway'e gider (ManageEngine deseninde de böyledir; distribution node durumları proxy'lemez, bant genişliği ve karmaşıklık azalır).
