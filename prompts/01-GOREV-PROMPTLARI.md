# Görev Promptları

Her prompt bir geliştirme görevini yapay zekâ kod asistanına verir. Promptları sırayla kullan; her biri ilgili dokümana atıf yapar. Sistem promptu (`00-SISTEM-PROMPTU.md`) her oturumda önce verilir.

---

## P1 — Platform iskeleti

> `docs/01-MIMARI-KARARLAR.md` ve `docs/07-DEPLOYMENT-HA-SCALING.md`'ye göre platform iskeletini kur: Kubernetes namespace'leri, Helm chart iskeleti, PostgreSQL (servis başına database), Redis, Kafka, OpenSearch, object storage bağlantıları. Her servisin `/healthz` ve `/readyz` uçlarını, yapılandırılmış loglamayı ve correlation ID middleware'ini içeren başlangıç şablonunu üret. CI hattını (build, test, image scan) tanımla. Kabul kriteri: boş servisler cluster'da ayağa kalkar ve health endpoint'leri 200 döner.

## P2 — identity-service

> `docs/02-BILESENLER-SERVISLER.md` §1.1 ve `docs/04-VERI-MODELI.md` §2'ye göre identity-service'i yaz. OIDC ile giriş (Entra ID/Keycloak uyumlu), JWT üretimi (kısa ömürlü access + refresh rotasyonu), RBAC + scope (global/site/group), enrollment token üretimi ve doğrulama, AD/LDAP senkronizasyon işçisi, MFA kaydı (TOTP). Her admin işlemi audit-service'e event olarak gönderir. Testler: yetki matrisi ve scope kısıtı senaryoları.

## P3 — agent-gateway ve enrollment

> `docs/03-AGENT-TASARIMI.md` ve `docs/05-API-SOZLESMESI.md` §2'ye göre agent-gateway'i yaz: mTLS zorunlu bağlantılar, cihaz sertifika doğrulama + CRL kontrolü, `/agent/v1/enroll` (enrollment kodu → dahili CA'dan sertifika üretimi), `/agent/v1/refresh` (jitter'lı `next_poll_after`), WebSocket bildirim kanalı (Redis pub/sub ile çok node yayını), cihaz başına rate limit. Kabul kriteri: sertifikasız istek reddedilir; 100 eşzamanlı sahte agent ile yük testi hata oranını raporlar.

## P4 — endpoint-core ve envanter

> `docs/02` §2.1 ve `docs/04` §3'e göre endpoint-core'u yaz: cihaz kaydı, envanter işleme (snapshot + güncel yazılım upsert), dinamik grup kuralları, politika sürümleme ve atama, uyumluluk hesaplama. Envanter yüklemesi idempotent olmalı (aynı snapshot iki kez gelirse tek kayıt). Event'leri yayınla: `endpoint.enrolled`, `endpoint.inventory.updated`, `endpoint.compliance.changed`.

## P5 — Agent (Windows) v1

> `docs/03-AGENT-TASARIMI.md`'ye göre Windows agent'ını yaz: servis olarak kurulum, enrollment, mTLS transport, 90 dk jitter'lı refresh döngüsü, SQLite yerel kuyruk, envanter toplama (WMI/registry), görev yürütme (sessiz kurulum + exit code raporlama), içerik indirme (önce distribution node, hash doğrulama, resumable), kendi kendini imza doğrulamalı güncelleme. Kabul kriteri: cihaz yeniden başlasada kuyruk kaldığı yerden devam eder; ağ kesintisinde görevler birikir, bağlantıda gönderilir.

## P6 — Distribution node

> `docs/02` §4 ve `docs/05` §5'e göre distribution-node'u yaz: merkezden mTLS ile içerik replikasyonu, LAN'dan agent'lara hash doğrulamalı sunum, LRU disk kotası, sağlık raporu. Replikasyon politikası merkezden yönetilir (zaman penceresi, bant genişliği limiti). Kabul kriteri: 5 GB'lık içerik merkezden bir kez iner, 50 agent LAN'dan çeker; WAN trafiği ölçülerek raporlanır.

## P7 — Patch servisi

> `docs/02` §2.2 ve `docs/04` §4'e göre patch-service'i yaz: vendor katalog senkronizasyonu (Microsoft, Apple, Linux repoları), tarama sonuçları işleme, CVSS/EPSS önceliklendirme, dalga bazlı dağıtım (pilot→%25→%100, maintenance window, reboot politikası), başarısız cihaz retry'ı. Agent tarama modülünü (WUA API) P5 agent'ına entegre et. Kabul kriteri: 100 cihazlık pilot grupta eksik patch listesi doğru çıkar ve dağıtım dalgaları otomatik ilerler.

## P8 — Software deploy

> `docs/02` §2.3'e göre software-deploy servisini yaz: paket yükleme (malware taraması + hash), dağıtım görevi (hedefleme, zaman penceresi), durum takibi ve log toplama. P6 distribution node ile replikasyon entegrasyonu yap. Kabul kriteri: 200 MB'lık paketin 100 cihaza dağıtımı şube başına tek WAN akışıyla tamamlanır.

## P9 — ITSM (ServiceDesk)

> `docs/02` §3.1 ve `docs/04` §6'ya göre itsm-service'i yaz: ticket durum makinesi, SLA motoru (iş saatleri takvimi), atama ve otomasyon kuralları, talep kataloğu + onay zincirleri, self-servis portal API'si. Endpoint olaylarından otomatik ticket köprüsünü kur (`endpoint.compliance.changed` → kural → ticket). Kabul kriteri: ticket yaşam döngüsü uçtan uca testlerle kapsanır; SLA ihlali bildirimi üretilir.

## P10 — Asset/CMDB

> `docs/02` §3.2'ye göre asset-service'i yaz: varlık kaydı, cihaz kaydıyla senkron, CMDB ilişki grafı, lisans kullanımı hesaplama (kurulu yazılım verisinden). Kabul kriteri: lisans uyumsuzluğu raporu (kurulu > satın alınan) doğru üretilir.

## P11 — Remote control + PAM

> `docs/02` §2.4 ve §3.5'e göre remote-service ve pam-service'i yaz: WebSocket relay ile ekran paylaşımı, kullanıcı onay akışı, oturum kaydı (object storage), PAM kasası (envelope encryption, KMS), LAPS tarzı yerel admin parola üretimi, oturum onay zinciri. Remote oturum PAM politikasına tabi olmadan başlayamaz. Kabul kriteri: onaysız oturum denemesi reddedilir; kayıtlar denetimde oynatılabilir.

## P12 — SIEM pipeline

> `docs/02` §3.4 ve `docs/01` ADR-06'ya göre siem-service'i yaz: collector'lar (syslog, WMI, REST API), Kafka pipeline (`log.raw → log.normalized → log.enriched`), normalize edilmiş ortak şema, OpenSearch indexing + ILM (30 gün hot → cold), korelasyon motoru (DSL ile kural), risk skorlama, incident workbench API'si, tehdit istihbaratı feed senkronu. Kabul kriteri: 600 GB/gün simülasyonunda kayıp sıfır; brute-force korelasyon kuralı test olayında incident üretir.

## P13 — Monitoring

> `docs/02` §3.3'e göre monitoring-service'i yaz: agentless keşif (ICMP/SNMP), şube probe'ları distribution node üzerinden, template bazlı poll, eşik alarmı, topoloji. Metrikler TSDB'de saklanır. Kabul kriteri: 500 node 60 sn poll ile izlenir; alarm korelasyonu tek kök nedeni tek incident olarak açar.

## P14 — Vulnerability, DLP, EDR çekirdeği

> `docs/02` §2.5, §2.6, §2.9'a göre üç servisi yaz: vulnerability (CVE eşleme, EPSS öncelik, patch'e remediation görevi), dlp (USB cihaz kontrol politikası, hassas veri regex kuralları, olay raporlama), edr (telemetri toplama, containment komutları: ağ izolasyonu, süreç sonlandırma). Kabul kriteri: kritik CVE bulunan cihaza otomatik remediation görevi açılır ve ITSM ticket'ı oluşur.

## P15 — MDM, DEX, reporting

> `docs/02` §2.7, §2.8, §3.6'ya göre mdm-service (ABM/Android Enterprise kaydı, profil ve uygulama dağıtımı, uzaktan silme), dex-service (agent telemetrisinden skorlar) ve reporting-service'i (servislerden event ile beslenen analitik DB, çapraz dashboard sorguları, zamanlanmış rapor) yaz. Kabul kriteri: mobil cihaz kaydı ve profil dağıtımı uçtan uca; DEX skoru cihaz bazında günlük hesaplanır.

## P16 — Konsol (frontend)

> Tüm admin API'lerine göre React konsolunu yaz: OIDC giriş + MFA, cihaz listesi/detayı, politika editörü, patch uyumluluk dashboard'ı, ticket yönetimi, SIEM incident workbench, canlı güncellemeler için WebSocket. Scope bazlı yetki: kullanıcı yalnızca yetkili olduğu site/cihazları görür. Erişilebilirlik (WCAG 2.1 AA) ve responsive tasarım dahil. Kabul kriteri: ana akışlar (`docs/10-KULLANIM-AKISLARI.md`) konsoldan eksiksiz yürütülebilir.

## P17 — Yük ve güvenlik testi

> `docs/07` §4 kapasite varsayımlarıyla yük testi yaz: 2.000 sahte agent (refresh + envanter + tarama), 600 GB/gün log simülasyonu, 30 eşzamanlı remote oturum. Güvenlik testi: sahte sertifika, süresi dolmuş enrollment kodu, yetki aşımı (scope dışı cihaza işlem), paket hash manipülasyonu senaryolarının reddedildiğini doğrula. Sonuçları rapora dök.
