# 02 — Bileşenler ve Servis Şartnameleri

Her servis için: sorumluluk, temel fonksiyonlar, veri sahibi olduğu tablolar, tükettiği/ürettiği event'ler, ölçek notu. Servisler bağımsız deploy edilir; hepsi `identity` servisinden JWT doğrular.

## 1. Platform çekirdek servisleri

### 1.1 identity-service (Kimlik ve Erişim)
- **Sorumluluk:** Admin kullanıcıları, roller (RBAC), OIDC/OAuth2, MFA, API token/cihaz sertifika yaşam döngüsü, AD/LDAP ve IdP (Entra ID, Okta) senkronizasyonu, self-service şifre sıfırlama (SSPR) politikaları.
- **Fonksiyonlar:** Kullanıcı CRUD, rol/yetki matrisi, scope bazlı yetkilendirme (şube/OU bazlı admin kısıtı), oturum yönetimi, audit log (kimin ne yaptığı), enrollment token üretimi.
- **Veri:** `users, roles, permissions, role_permissions, user_roles, sessions, enrollment_tokens, device_certificates, sync_sources`
- **Event:** `identity.user.created/updated/deleted`, `identity.role.changed`
- **Ölçek:** Düşük throughput; 2 replica yeterli.

### 1.2 api-gateway
- **Sorumluluk:** Dış HTTP trafiğinin tek giriş noktası. TLS termination, JWT doğrulama, rate limit, istek loglama, routing.
- **Teknoloji:** Envoy veya Kong veya Traefik. Admin konsolu ve agent API'leri ayrı route grupları (agent route'ları mTLS ister).
- **Ölçek:** CPU bazlı HPA.

### 1.3 agent-gateway (Agent İletişim Katmanı)
- **Sorumluluk:** Agent'ların mTLS ile bağlandığı uç nokta. Refresh (pull) istekleri, heartbeat, envanter yükleme, tarama sonucu yükleme, WebSocket bildirim kanalı, içerik indirme yetkilendirmesi (kısa ömürlü presigned URL).
- **Fonksiyonlar:** Cihaz sertifika doğrulama (mTLS), cihaz kimliği → agent kaydı eşlemesi, jitter'lı refresh zamanlaması için `next_poll_after` hesabı, WebSocket bağlantı yönetimi (Redis pub/sub ile node'lar arası bildirim yayını), yüklenen veriyi ilgili servise event olarak iletme.
- **Veri:** Kalıcı veri tutmaz (stateless); Redis'te aktif WebSocket bağlantıları ve son görülme zamanları.
- **Throughput hesabı:** 2.000 cihaz × 90 dk = saniyede ~0,4 refresh isteği; her biri ~50–200 KB JSON. Tek node rahat taşır; HA için 2+ replica.
- **Güvenlik:** mTLS zorunlu, sertifika iptal listesi (CRL) 1 saatte bir yenilenir, cihaz başına rate limit (örn. 60 istek/dk).

### 1.4 notification-service
- **Sorumluluk:** Admin konsoluna ve mobil uygulamaya anlık bildirimler (push), e-posta/Slack/Teams webhook'ları, SMS (opsiyonel).
- **Event:** Tüm servislerden `*.alert.*` konularını dinler.

### 1.5 audit-service
- **Sorumluluk:** Tüm admin eylemlerinin değişmez (append-only) denetim kaydı. Kim, ne zaman, hangi cihazda, hangi işlemi yaptı. SIEM'e forward edilir.
- **Veri:** `audit_events` (ayrı PostgreSQL, partitioning by month).

## 2. Endpoint servisleri

### 2.1 endpoint-core (Cihaz Kaydı ve Politikalar)
- **Sorumluluk:** Cihaz kaydının (device registry) tek kaynağı. Envanter (donanım, yazılım listesi, kullanıcı, ağ), politika motoru (config profiles), uyumluluk durumu.
- **Fonksiyonlar:** Enrollment (tek kullanımlık kod + sertifika üretimi), envanter işleme, politika atama (kural tabanlı: OU, şube, grup, işletim sistemi), politika sürümleme, compliance hesaplama.
- **Veri:** `devices, device_inventory_snapshots, device_software, policies, policy_assignments, device_policy_state, groups, group_members`
- **Event:** `endpoint.inventory.updated`, `endpoint.enrolled`, `endpoint.compliance.changed`
- **Ölçek:** Yazma yoğunluğu düşük (90 dk'da bir envanter).

### 2.2 patch-service
- **Sorumluluk:** OS ve üçüncü parti uygulama patch yaşam döngüsü: tarama planlama, eksik patch tespiti, onay akışı, dağıtım, doğrulama, rollback.
- **Fonksiyonlar:** Patch kataloğu senkronizasyonu (vendor feed'leri: Microsoft Update Catalog, Apple SUS, Linux repo metadata, üçüncü parti uygulama tanımları), tarama sonuçları işleme, severity/CVSS bazlı önceliklendirme, dağıtım dalgaları (pilot → %10 → %100), reboot yönetimi, uyumluluk raporları.
- **Veri:** `patch_catalog, patches, device_patch_state, scan_jobs, deployment_waves, deployments`
- **Event:** `patch.scan.completed`, `patch.deployed`, `patch.failed`
- **Ölçek:** Tarama sonuçları Kafka üzerinden; katalog senkronu günlük.

### 2.3 software-deploy (Yazılım Dağıtımı)
- **Sorumluluk:** Paket oluşturma/yükleme, dağıtım görevleri, zamanlama, bağımlılık, sessiz kurulum parametreleri, kaldırma.
- **Fonksiyonlar:** Paket deposu (object storage referansları + hash), hedefleme (grup/OU/koşul), zaman penceresi (maintenance window), retry/rollback, kurulum durumu takibi.
- **Veri:** `packages, package_versions, deployment_tasks, task_targets, task_executions`
- **Event:** `software.deployment.created/updated/completed`

### 2.4 remote-service (Uzaktan Destek)
- **Sorumluluk:** Remote control oturumları (WebSocket relay), dosya transferi, chat, oturum kaydı, onay akışı.
- **Fonksiyonlar:** Oturum başlatma (admin → agent'a bildirim → kullanıcı onayı → relay), ekran paylaşımı (WebRTC data channel veya WebSocket binary), oturum kaydı (opsiyonel, object storage), PAM politikası kontrolü.
- **Veri:** `remote_sessions, session_recordings`
- **Ölçek:** 30 eşzamanlı oturum varsayımı; her oturum ~2–5 Mbps relay trafiği.

### 2.5 vulnerability-service
- **Sorumluluk:** Zafiyet tarama sonuçları (agent tabanlı tarama + credentialed scan), CVSS/EPSS önceliklendirme, remediation takibi (patch-service'e görev açma).
- **Veri:** `vulnerabilities, device_vulnerabilities, scan_results`
- **Event:** `vuln.found`, `vuln.remediated`

### 2.6 edr-service (uç nokta algılama/yanıt)
- **Sorumluluk:** Agent sensöründen gelen güvenlik telemetrisi (süreç, dosya, ağ olayları), tehdit işleme kuralları, otomatik containment (ağ izolasyonu, süreç sonlandırma) komutları.
- **Not:** Tam EDR analitiği ayrı ürün ölçeğindedir; bu tasarımda sensör telemetrisi + kural motoru + containment komutları tanımlanır, ML analitiği faz 2'dir.
- **Veri:** `threat_events, incidents, containment_actions`

### 2.7 mdm-service (Mobil Cihaz Yönetimi)
- **Sorumluluk:** iOS/Android cihaz kaydı, profil dağıtımı (Wi-Fi, VPN, e-posta), uygulama dağıtımı (Apple VPP / Google Play Managed), uzaktan silme, uyumluluk politikaları (jailbreak/root tespiti).
- **Entegrasyon:** APNs ve FCM push servisleri; Apple Business Manager / Android Enterprise token'ları.
- **Veri:** `mobile_devices, mobile_profiles, mobile_apps, mobile_commands`

### 2.8 dex-service (Dijital Çalışan Deneyimi)
- **Sorumluluk:** Agent'tan gelen performans telemetrisi (boot süresi, uygulama açılış, donma, crash), DEX skorları, kullanıcı anketleri.
- **Veri:** `dex_samples, dex_scores, surveys`

### 2.9 dlp-service
- **Sorumluluk:** Endpoint DLP politikaları: USB cihaz kontrolü, hassas veri (regex/EDM) taraması, pano/ekran görüntüsü kontrolü, olay raporlama.
- **Veri:** `dlp_policies, dlp_events`

## 3. Operasyon servisleri

### 3.1 itsm-service (ServiceDesk)
- **Sorumluluk:** Incident, request, problem, change yönetimi; SLA motoru; onay akışları; otomasyon kuralları (tetikleyici → eylem); portal (kullanıcı self-servis).
- **Fonksiyonlar:** Ticket CRUD + durum makinesi (New → Assigned → In Progress → Resolved → Closed), SLA hesaplama (iş saatleri takvimleri), atama kuralları, şablonlar, katalog talepleri, CMDB ilişkisi (cihaz/kullanıcı linki).
- **Veri:** `tickets, ticket_history, sla_policies, sla_breaches, catalog_items, approvals, technicians, teams`
- **Event:** `itsm.ticket.created/updated/sla_breached`
- **Entegrasyon:** Endpoint servislerinden gelen olaylar otomatik ticket açabilir (örn. disk dolu → incident).

### 3.2 asset-service (Varlık + CMDB)
- **Sorumluluk:** Tüm varlıkların kaydı (cihaz, yazılım lisansı, sunucu, ağ cihazı), CMDB ilişkileri (cihaz–kullanıcı–servis–lokasyon), satın alma/kira yaşam döngüsü, lisans uyumluluğu.
- **Veri:** `assets, asset_relationships, licenses, license_assignments, purchase_records`

### 3.3 monitoring-service (OpManager muadili)
- **Sorumluluk:** Ağ/sunucu/uygulama izleme: ICMP/SNMP/WMI/SSH agentless keşif ve poll, eşik tabanlı alarm, topoloji haritası, NetFlow toplama (opsiyonel).
- **Fonksiyonlar:** Keşif (IP aralığı tarama), cihaz template'leri, poller servisleri (şubede distribution node üzerinden), alarm korelasyonu, performans grafikleri (OpenSearch/TSDB).
- **Veri:** `monitored_nodes, metrics_definitions, alarms, topology`
- **Ölçek:** 2.000 cihazda ~500 kritik node poll edilir; 60 sn poll interval.

### 3.4 siem-service (Log360 muadili)
- **Sorumluluk:** Log toplama, normalize etme, enrichment, indexing, korelasyon, UEBA, risk skorlama, incident workbench.
- **Bileşenler:**
  - **Collector:** Agentless (syslog, WMI, API) ve agent tabanlı toplama; DMZ gateway (reverse proxy) remote site logları için.
  - **Pipeline:** Kafka topic'leri (`log.raw` → parse → `log.normalized` → `log.enriched`).
  - **Storage:** OpenSearch hot (30 gün), object storage cold (1 yıl+ sıkıştırılmış/şifreli).
  - **Detection:** Korelasyon kuralları (SQL-benzeri DSL), tehdit istihbaratı feed'leri, UEBA baseline'ları, MITRE ATT&CK eşlemesi, risk skoru.
  - **Console API:** Arama, incident listesi, dashboard verisi.
- **Veri:** `correlation_rules, incidents, threat_feeds, detection_rules`
- **Ölçek:** 600 GB/gün ham log varsayımı; ingestion yatay ölçekli, 3 node'dan başlanır.

### 3.5 pam-service (Ayrıcalıklı Erişim)
- **Sorumluluk:** Kasalar (vault), parola rotasyonu, ayrıcalıklı oturum başlatma/onay, oturum kaydı, LAPS (yerel admin parolası) yönetimi.
- **Veri:** `vaults, secrets_metadata (parolalar şifreli, KMS/HSM), pam_sessions, rotation_jobs`
- **Güvenlik:** Parolalar uygulama katmanında envelope encryption (KMS master key); düz metin veritabanında tutulmaz.

### 3.6 reporting-service (Analytics)
- **Sorumluluk:** Tüm servislerden veri çekip çapraz raporlar ve dashboard'lar; zamanlanmış rapor dağıtımı (PDF/e-posta).
- **Yaklaşım:** Servis veritabanlarına read replica üzerinden veya event'leri Kafka'dan tüketerek kendi analitik veritabanını (columnar: ClickHouse veya PostgreSQL + materialized view) besler.

## 4. Şube bileşenleri

### 4.1 distribution-node (şube sunucusu)
- **Sorumluluk:** İçerik cache (patch/paket), merkezden replikasyon, LAN'dan agent'lara içerik sunumu, lokal monitoring probe relay'i, SIEM log relay'i.
- **Fonksiyonlar:** Replikasyon politikası (merkezden periyodik çekme), hash doğrulama, disk kotası yönetimi (LRU), health raporu.
- **Kurulum:** Merkezden otomatik dağıtılır (agent gibi enrollment ile), tek binary + systemd/Windows service.

## 5. Servisler arası iletişim özeti

| Tip | Kullanım |
|---|---|
| REST (admin konsolu → servisler) | Senkron CRUD ve sorgular |
| gRPC/mTLS (agent-gateway ↔ servisler) | İç iletişimde opsiyonel; varsayılan REST + mTLS |
| Kafka event | Servisler arası asenkron olaylar, SIEM pipeline |
| WebSocket | Agent bildirimi, remote control relay, konsol canlı güncellemeler |

Detay: `05-API-SOZLESMESI.md`.
