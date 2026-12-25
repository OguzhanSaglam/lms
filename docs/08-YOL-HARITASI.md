# 08 — Uygulama Yol Haritası ve Faz Planı

Bu mimari production hedeflidir; fazlar "MVP kesintisi" değil, risk sırasına göre devreye alma basamaklarıdır. Her faz kendi içinde üretim kalitesindedir (test, CI/CD, dokümantasyon, güvenlik).

## Faz 0 — Platform çekirdeği (ay 1–2)

**Kapsam:** Kimlik (OIDC + RBAC + scope), API gateway, agent-gateway (mTLS), PostgreSQL/Kafka/Redis/Object storage altyapısı, audit-service, CI/CD, Helm chart'ları, konsol iskeleti (login, cihaz listesi).

**Kabul kriteri:** Bir test cihazı enrollment kodu ile kaydolur, mTLS ile refresh yapar, envanteri sunucuya iletir.

## Faz 1 — Endpoint çekirdek (ay 2–4)

**Kapsam:** endpoint-core (envanter, grup, politika motoru), agent v1 (Windows + macOS: enrollment, refresh, envanter, politika uygulama), yazılım dağıtımı, temel patch tarama/dağıtım (Windows), distribution node v1, konsol: cihaz detay, politika ekranları.

**Kabul kriteri:** 100 pilot cihazda yazılım dağıtımı ve patch döngüsü uçtan uca çalışır; distribution node bant genişliği kazancı ölçülür.

## Faz 2 — ITSM + Asset (ay 4–6)

**Kapsam:** itsm-service (ticket yaşam döngüsü, SLA, katalog, onay, otomasyon kuralları), asset-service (CMDB), ServiceDesk portal, endpoint olaylarından otomatik ticket.

**Kabul kriteri:** Helpdesk günlük işini yeni sistemden yürütür; SLA raporları üretilir.

## Faz 3 — Güvenlik genişlemesi (ay 6–8)

**Kapsam:** patch-service tam (çoklu OS, üçüncü parti katalog, dalga dağıtımı), vulnerability-service, dlp-service (USB kontrolü), edr-service temel (telemetri + containment komutları), remote-service (relay + kayıt), pam-service (kasa + LAPS).

**Kabul kriteri:** Aylık patch döngüsü %95 uyumlulukla kapanır; remote oturumlar PAM politikasına tabi çalışır.

## Faz 4 — SIEM ve izleme (ay 8–10)

**Kapsam:** siem-service (ingestion pipeline, OpenSearch, korelasyon kuralları, incident workbench, UEBA temel), monitoring-service (agentless poll, alarm, topoloji), AD/M365 connector'ları.

**Kabul kriteri:** 600 GB/gün log senaryosu yük testinde kayıpsız işlenir; korelasyon kuralları brute-force senaryosunu yakalar.

## Faz 5 — Mobil, DEX, analitik (ay 10–12)

**Kapsam:** mdm-service (iOS/Android), dex-service, reporting-service (çapraz dashboard'lar), OS provisioning (opsiyonel), ZTNA (opsiyonel), MSP çok kiracılılık hazırlığı (`tenant_id` aktifleştirme).

**Kabul kriteri:** Mobil cihazlar ABM/Android Enterprise üzerinden kaydolur; DEX skorları konsolda görünür.

## Faz sonrası sürekli iyileştirme

- Peer-to-peer şube içi içerik dağıtımı (distribution node yükünü azaltır).
- EDR analitiğinde ML tabanlı davranış analizi.
- Agent için Linux tam desteği (tarama/dağıtım/remote).
- Delta patch indirme (yalnızca değişen bloklar).

## Ekip ve tahmin notları

- Çekirdek ekip: 2 backend, 1 frontend, 1 agent mühendisi, 1 DevOps, 1 QA. Faz 0–1 kritik yoldur; ITSM ve SIEM paralel ilerleyebilir.
- En riskli alanlar: agent güvenilirliği (her OS sürümünde test), SIEM ingestion kapasitesi, macOS remote kontrol izinleri (TCC).
- Her faz sonunda 100–200 cihazlık pilot grup ile gerçek kullanım testi yapılır; Faz 1 sonrası pilot 500 cihaza çıkarılır.
