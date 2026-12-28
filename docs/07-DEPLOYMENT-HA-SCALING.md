# 07 — Deployment, Yüksek Erişilebilirlik ve Ölçekleme

## 1. Üretim topolojisi (2.000 cihaz)

### Merkez (HQ / veri merkezi veya private cloud)

| Bileşen | Node sayısı | Kaynak (başlangıç) | Not |
|---|---|---|---|
| Kubernetes control plane | 3 | 2 vCPU / 4 GB | Yönetimli K8s ise sağlayıcıda |
| Worker node'lar | 3–5 | 8 vCPU / 32 GB | Servis replica'ları buraya |
| PostgreSQL primary + standby | 2 | 4 vCPU / 16 GB, 500 GB SSD | Patroni veya yönetimli; senkron replikasyon |
| Redis (Sentinel/Cluster) | 3 | 2 vCPU / 8 GB | Cache + WS pub/sub |
| Kafka | 3 broker | 4 vCPU / 16 GB | RF=3, min.insync.replicas=2 |
| OpenSearch | 3 node | 8 vCPU / 32 GB, 1 TB SSD | SIEM hot storage; veri node'ları ayrı olabilir |
| Object storage | S3 uyumlu | — | Bulut S3, Ceph ya da çok sunuculu başka bir S3 deposu |
| Load balancer / ingress | 2 | — | API gateway + agent gateway |
| SIEM ingestion node'ları | 2–3 | 8 vCPU / 32 GB | Kafka producer'lar |
| Distribution node (merkez) | 1 | 4 vCPU / 8 GB, 2 TB | HQ cache |

Şube başına (≥15 cihaz): 1 distribution node — 2 vCPU / 4 GB, 500 GB disk (önerilen; minimum 100 GB).

### Ölçek eşikleri

| Cihaz sayısı | Değişiklik |
|---|---|
| <200 | Tek node Docker Compose paketi yeterli (bkz. `infra/docker-compose.yml`) |
| 200–1.000 | K8s tek AZ, servisler 2 replica, DB primary+standby |
| 1.000–5.000 (bu tasarımın hedefi) | Yukarıdaki tablo; Kafka/OpenSearch 3 node |
| >5.000 | Bölgesel distribution hiyerarşisi (regional DS → branch DS), OpenSearch veri node'ları artar, agent-gateway HPA |

## 2. Yüksek erişilebilirlik

- **Stateless servisler:** En az 2 replica, PodDisruptionBudget, rolling update (zero-downtime).
- **PostgreSQL:** Senkron standby; failover <30 sn. WAL arşivi ile PITR 35 gün.
- **Kafka:** RF=3; ingestion downstream'den bağımsız çalışır (log düşmez).
- **OpenSearch:** Replica shard'lar; node kaybında otomatik kurtarma.
- **Agent-gateway:** WebSocket bağlantıları node'a yapışıktır; node düşerse agent'lar diğer node'a yeniden bağlanır (birkaç saniye). Kısa süreli kopukluk kritik değildir (90 dk refresh yedeği var).
- **Object storage:** Erasure coding veya bulut S3 dayanıklılığı.

## 3. Felaket kurtarma (DR)

- Hedef: RPO 15 dk (WAL arşiv aralığı), RTO 4 saat (tek bölge varsayımı).
- Günlük tam yedek + sürekli WAL → aynı bölgedeki ayrı storage hesabı; object storage cross-region replication (varsa).
- DR tatbikatı: çeyrekte bir restore testi (yedek yalnızca test edilmişse gerçektir).

## 4. Kapasite hesapları

**Agent trafiği:** 2.000 cihaz, 90 dk refresh, ortalama 100 KB istek+yanıt → günde ~2,1 GB kontrol trafiği; merkez bant genişliğinde ihmal edilebilir. Envanter güncellemeleri bunun üstüne eklenir (günlük ~2.000 × 200 KB = 400 MB).

**İçerik trafiği:** Aylık patch döngüsünde tipik kümülatif içerik ~3–5 GB. Merkez→şube tek akış (8 şube × 5 GB = 40 GB WAN), şube içi LAN. Doğrudan merkezden indiren roaming cihazlar: 500 cihaz × 5 GB = 2,5 TB/ay internet çıkışı — bu yüzden presigned URL'ler CDN/object storage üzerinden sunulur, uygulama sunucusundan değil.

**SIEM:** 2.000 cihaz × 300 MB/gün ham log = 600 GB/gün. Parse+filtre sonrası hot'a giren ~%12 ≈ 72 GB/gün index'li veri (sıkıştırılmış). 30 gün hot ≈ 2,2 TB. OpenSearch 3 node × 1 TB ile başlanır, ILM ile cold'a geçiş. Ingestion: 600 GB/gün ≈ 7 MB/sn ortalama, tepe 3× ≈ 21 MB/sn — 2 ingestion node + Kafka rahat taşır.

**Veritabanı büyümesi:** Cihaz başına günde ~1 envanter güncellemesi + tarama sonuçları ≈ 2.000 × 1 MB = 2 GB/gün ham yazma (çoğu upsert). PostgreSQL 500 GB disk 6 aylık başlangıç için yeterlidir; partition ve arşiv politikaları (`04-VERI-MODELI.md` §12) büyümeyi kontrol eder.

## 5. Dağıtım süreci

- CI: build → unit/integration test → image scan → Helm chart güncelleme.
- CD: GitOps (ArgoCD) veya Helm + pipeline. Üretim deploy'ları onaylı; veritabanı migration'ları backward-compatible (expand-migrate-contract deseni).
- Agent güncellemesi: kademeli dalga (pilot %5 → %25 → %100), otomatik rollback (imza/hash hatasında).
- Distribution node güncellemesi: merkezden otomatik (ManageEngine deseninde olduğu gibi), node başına dalga.

## 6. Gözlenebilirlik (sistemin kendisi için)

- Metrikler: Prometheus formatında; her servis `/metrics`.
- Loglar: yapılandırılmış JSON → SIEM'in kendisine (kendi loglarını da toplar; özyinelemeyi önlemek için ayrı index).
- Tracing: OpenTelemetry; örnekleme %10.
- Kendi alarm eşikleri: agent-gateway hata oranı, Kafka consumer lag, PostgreSQL replication lag, OpenSearch disk %80, sertifika süresi dolan cihazlar.

## 7. Küçük kurulum (Docker Compose)

200 cihaz altı ortamlar için `infra/docker-compose.yml`: PostgreSQL, Redis, Kafka (tek broker), OpenSearch (tek node), ClamAV, VictoriaMetrics, tüm servisler, versitygw (S3). Kurulum: `infra/install.sh` (docs/09 §1). Aynı container image'ları kullanılır; K8s'e geçiş veri taşınarak yapılır. Bu paket production hedefi için K8s'tir; Compose yalnızca küçük ölçek içindir.
