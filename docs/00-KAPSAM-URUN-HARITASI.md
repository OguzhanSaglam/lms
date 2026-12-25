# 00 — Kapsam ve ManageEngine Ürün Haritası

Bu paket, ManageEngine ürün ailesinin kapsadığı yetenekleri tek bir production platformunda birleştiren bir sistemin mimarisini tanımlar. Hedef ölçek: **1.000–2.000 endpoint**, çok şubeli (WAN) yapı, on-premise veya private cloud deployment. MVP değildir; her modül üretim kalitesinde tasarlanmıştır.

## 1. ManageEngine ürün ailesi (referans kapsam)

Kaynak: ManageEngine resmi ürün sayfası, Aralık 2026 itibarıyla tarandı.

### 1.1 Identity and Access Management

| Ürün | Yetenek | Bu paketteki karşılığı |
|---|---|---|
| ADManager Plus | AD, Microsoft 365, Exchange yönetimi ve raporlama | Identity modülü: kullanıcı/bilgisayar yaşam döngüsü, otomasyon |
| ADAudit Plus | Hibrit AD, bulut ve dosya denetimi | Audit modülü (Log360'a besler) |
| ADSelfService Plus | MFA, SSPR, SSO | Identity modülü: self-service portal |
| Exchange Reporter Plus | Hibrit Exchange raporlama/denetim | Raporlama şablonları |
| RecoveryManager Plus | AD/M365/Exchange yedek ve geri yükleme | Backup modülü (opsiyonel faz) |
| AD360 / Identity360 | Hibrit iş gücü IAM | Identity modülü çekirdeği |
| M365 Manager Plus | M365 yönetimi, raporlama, denetim | Identity modülü: M365 connector |
| PAM360 | Birleşik ayrıcalıklı erişim yönetimi | PAM modülü |
| Password Manager Pro | Kurumsal parola yönetimi | PAM modülü: kasalar |
| Access Manager Plus | Güvenli uzak erişim, ayrıcalıklı oturum kaydı | PAM + Remote modülü |
| Key Manager Plus | SSL/TLS sertifika yaşam döngüsü | PKI modülü |

### 1.2 Unified Service Management

| Ürün | Yetenek | Karşılığı |
|---|---|---|
| ServiceDesk Plus | ITSM: incident, problem, change, request, CMDB | ITSM modülü (çekirdek) |
| SupportCenter Plus | Faturalı müşteri desteği | MSP fazı (opsiyonel) |
| AssetExplorer | IT varlık yönetimi + CMDB | Asset/CMDB modülü |

### 1.3 Unified Endpoint Management and Security

| Ürün | Yetenek | Karşılığı |
|---|---|---|
| Endpoint Central | LMS+EPP platformu: yazılım dağıtımı, patch, config, remote control, asset | **Çekirdek endpoint modülü** |
| Patch Manager Plus | Çoklu OS + 1.100+ üçüncü parti uygulama patch | Patch modülü |
| Patch Connect Plus | ConfigMgr/Intune üzerinden üçüncü parti patch | Patch modülü connector |
| Mobile Device Manager Plus | MDM: onboarding'den emekliliğe | MDM modülü |
| Remote Access Plus | Sohbet/ses/video entegreli uzaktan destek | Remote modülü |
| OS Deployer | Otomatik OS imajı ve rol bazlı dağıtım | OS provisioning modülü |
| RMM Central | MSP için ağ izleme + endpoint yönetimi | MSP fazı |
| DEX Manager Plus | Dijital çalışan deneyimi (DEX) | DEX modülü |
| Vulnerability Manager Plus | Önceliklendirilmiş zafiyet yönetimi | Vuln modülü |
| Application Control Plus | Uygulama kontrolü, endpoint ayrıcalık yönetimi | Endpoint security |
| Device Control Plus | Çevre birimi kontrolü, veri sızıntısı önleme | Endpoint security |
| Browser Security Plus | Tarayıcı izolasyonu, kilitleme, aktivite takibi | Endpoint security |
| Endpoint DLP Plus | Hassas veri koruma, uyumluluk | DLP modülü |
| Ransomware Protection Plus | Gerçek zamanlı ransomware azaltma, dosya kurtarma | EPP modülü |
| Malware Protection Plus | Yeni nesil antivirüs | EPP modülü |
| Endpoint Central EDR | AI tehdit işleme, otomatik remediation | EDR modülü |
| Secure Private Access | Sıfır güven (zero-trust) iç uygulama erişimi | ZTNA modülü |

### 1.4 IT Operations Management and Observability

| Ürün | Yetenek | Karşılığı |
|---|---|---|
| OpManager / OpManager Nexus | Ağ, sunucu, depolama performans izleme | Monitoring modülü |
| Site24x7 | Web sitesi ve dijital deneyim izleme | Monitoring (cloud probe) |
| Applications Manager | Uygulama, veritabanı, altyapı, dijital deneyim izleme | APM modülü |
| NetFlow Analyzer | Bant genişliği ve trafik analizi | Network modülü |
| Network Configuration Manager | Ağ değişikliği ve konfigürasyon yönetimi | Network modülü |
| Firewall Analyzer | Firewall kural, konfigürasyon, log yönetimi | SIEM beslemesi |
| OpUtils | IP adres ve switch port yönetimi | IPAM modülü |
| AlarmsOne | Merkezi IT alarm yönetimi | Alarm korelasyonu |
| DDI Central | DNS, DHCP, IP adres yönetimi | IPAM modülü |
| CloudSpend | Bulut maliyet gözlemlenebilirliği | FinOps modülü (opsiyonel) |

### 1.5 Security Information and Event Management

| Ürün | Yetenek | Karşılığı |
|---|---|---|
| Log360 | Birleşik SIEM + DLP + CASB | SIEM modülü (çekirdek) |
| EventLog Analyzer | Log ve IT uyumluluk yönetimi | Log pipeline |
| Firewall Analyzer | (yukarıda) | SIEM beslemesi |
| ADAudit Plus | (yukarıda) | SIEM beslemesi |
| DataSecurity Plus | Dosya denetimi, DLP, veri risk değerlendirmesi | DLP modülü |
| M365 Security Plus | Microsoft 365 güvenliği | SIEM connector |
| Cloud Security Plus | Bulut güvenlik izleme ve analitik | CSPM connector |
| FileAnalysis | Dosya güvenliği ve depolama analizi | Asset modülü |

### 1.6 Advanced IT Analytics ve diğerleri

Analytics Plus (birleşik IT analitiği, korelasyon), SaaS Manager Plus (SaaS ROI yönetimi), AppCreator (low-code uygulama geliştirme). Bu pakette Analytics, tüm modüllerin verisini tüketen ayrı bir analitik servis olarak tanımlanır; AppCreator kapsam dışıdır (low-code platform ayrı bir üründür, endpoint platformuna dahil edilmez).

## 2. ManageEngine'in çalışma mantığı (referans mimari)

Araştırılan resmi mimari dokümanlarından çıkarılan desenler:

1. **Agent–Server modeli:** Her endpoint'te hafif bir agent çalışır. Agent sunucuya periyodik olarak bağlanır (Endpoint Central'da varsayılan 90 dakika refresh cycle), politikaları çeker, durum ve envanter raporlar. Sunucu agent'a asla bağlantı başlatmaz; tüm bağlantılar agent'tan sunucuya outbound açılır. Bu, NAT/firewall arkasındaki cihazların yönetimini mümkün kılar.
2. **Distribution Server (şube sunucusu):** 10–15+ cihazı olan şubelerde hafif bir ara sunucu kurulur. Patch ve yazılım paketleri internetten **bir kez** indirilir, şubede cache'lenir; şube cihazları paketi LAN üzerinden çeker. Bant genişliği tasarrufu sağlar. Agent durum raporları yine doğrudan merkez sunucuya gider.
3. **İki aşamalı patch akışı:** (a) Tarama/değerlendirme — cihaz eksik patch'leri bildirir; (b) İndirme ve dağıtım — patch'ler önce sunucuda toplanır, sonra cihazlara dağıtılır. Patch veritabanı (vulnerability DB) merkezi olarak güncellenir, sunucu periyodik senkronize olur.
4. **Token + TLS güvenliği:** Her agent kurulumda benzersiz auth-token alır; her istekte token doğrulanır. İletişim TLS ile şifrelenir, agent sunucu sertifikasını doğrular. Agent→Distribution Server için dahili kök sertifika endpoint'e "Trusted Root" olarak kurulur.
5. **Port modeli (on-premise referansı):** 8020 (HTTP agent iletişimi), 8383 (HTTPS agent iletişimi), 8027 (on-demand bildirim, TCP), 8384 (agent→distribution server HTTPS), 8443 (konsol). Agent push kurulumu için 135/139/445 (SMB/RPC).
6. **Log360 katmanlı SIEM:** Ingestion (akıllı agent'lar + DMZ gateway cluster + dağıtık processor cluster) → Processing/Storage (Kafka-benzeri kuyruk, Elasticsearch hot storage, sıkıştırılmış cold storage, PostgreSQL ortak DB) → Detection (korelasyon motoru, UEBA, tehdit istihbaratı, risk skorlama, MITRE ATT&CK eşleme) → Investigation (incident workbench). Yatay ölçeklenebilirlik ve "asla log düşürme" ilkesi.
7. **Entegrasyon omurgası:** ServiceDesk Plus, Endpoint Central, OpManager, ADManager Plus, PAM360 ve Analytics Plus birbirine entegre çalışır; CMDB ve kimlik merkezi referanstır.

## 3. Bu paketin kapsam kararı

- **Dahil (çekirdek):** Endpoint yönetimi (agent, patch, yazılım dağıtımı, konfigürasyon, envanter), ITSM, Asset/CMDB, Identity, SIEM/Log, Monitoring, Remote Control, PAM, Vulnerability, EPP/EDR çekirdeği, MDM, DEX, DLP çekirdeği.
- **Opsiyonel fazlar:** OS provisioning, ZTNA, FinOps, MSP çok kiracılılık, backup/recovery.
- **Dahil değil:** Low-code platform (AppCreator muadili), kendi antivirüs motoru (EDR sensor entegrasyonu ayrı bir iş koludur; mimaride sensör API'si tanımlıdır).

Detaylar: `01-MIMARI-KARARLAR.md` (kararlar), `02-BILESENLER-SERVISLER.md` (modül şartnameleri).
