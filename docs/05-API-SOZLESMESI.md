# 05 — API Sözleşmesi

Tüm API'ler REST + JSON. Admin API'leri OAuth2/OIDC bearer token (JWT) ile; agent API'leri mTLS cihaz sertifikası ile doğrulanır. Sürümleme URL'dedir (`/v1`). Hata formatı RFC 7807 (Problem Details) kullanılır.

## 1. Ortak kurallar

- Base URL: `https://lms.kurum.local/api`
- Kimlik: `Authorization: Bearer <JWT>` (admin) veya mTLS istemci sertifikası (agent)
- Sayfalama: cursor tabanlı (`?cursor=...&limit=50`), yanıt `{data, next_cursor, total?}`
- Filtreleme: query parametreleri (`?status=active&site_id=...`)
- Idempotency: POST oluşturma işlemlerinde `Idempotency-Key` header'ı desteklenir
- Rate limit: admin 300 istek/dk/kullanıcı; agent 60 istek/dk/cihaz (429 + `Retry-After`)
- Zaman formatı: ISO 8601 UTC

Hata yanıtı örneği:

```json
{
  "type": "https://api.kurum.local/problems/validation",
  "title": "Validation failed",
  "status": 422,
  "detail": "hostname is required",
  "errors": [{"field": "hostname", "message": "required"}]
}
```

## 2. Agent API (mTLS, /agent/v1)

| Metot ve yol | Açıklama | İstek → Yanıt |
|---|---|---|
| `POST /agent/v1/enroll` | Enrollment kodu ile sertifika alma (kodsuz, ilk kayıt) | `{enrollment_code, hostname, serial_number, os_info}` → `{device_id, certificate_pem, private_key_pem, agent_config}` |
| `POST /agent/v1/refresh` | Heartbeat + değişiklik kontrolü | `{agent_version, last_policy_versions, pending_task_ids}` → `{next_poll_after_sec, policy_updates[], pending_tasks[], catalog_version, distribution_node}` |
| `POST /agent/v1/inventory` | Envanter gönderimi | `{hardware, software[], users[], network}` → `202 Accepted` |
| `GET /agent/v1/policies?since_version=` | Politika detayları | → `{policies[{id, version, definition}]}` |
| `GET /agent/v1/tasks/pending` | Bekleyen görevler | → `{tasks[{id, type, payload, deadline}]}` |
| `POST /agent/v1/tasks/{id}/status` | Görev durumu | `{state, exit_code, log, error}` → `200` |
| `POST /agent/v1/scan-results` | Tarama sonucu | `{scan_type, missing_patches[], installed_software[], vulnerabilities[]}` → `202` |
| `POST /agent/v1/content/token` | İçerik indirme tokenı | `{content_hash}` → `{download_url (presigned, 15 dk), distribution_node_url?}` |
| `POST /agent/v1/telemetry` | DEX/EDR telemetrisi (batch) | `{samples[]}` → `202` |
| `GET /agent/v1/ws` | WebSocket bildirim kanalı | Upgrade; mesaj tipleri: `refresh_now`, `remote_request`, `task_available` |

### Uygulamada eklenen agent uçları

| Uç | Amaç |
|---|---|
| `POST /agent/v1/renew` | Sertifika yenileme (CSR ile) |
| `GET /agent/v1/catalog?os=` | Tarama için yama kataloğu |
| `GET /agent/v1/content/{hash}?exp&sig` | Süreli bağlantıyla paket indirme (Range destekler) |
| `GET /agent/v1/remote/{session}` | Uzak oturum relay WebSocket'i |
| `GET /agent/v1/node/replication`, `POST /agent/v1/node/report` | Şube sunucusunun indirme listesi ve durum raporu |
| `GET/POST /agent/v1/node/probes` | Şube içinden izleme kontrolleri |

## 3. Admin API özeti (JWT, /api/v1)

### Cihazlar ve envanter
| Metot ve yol | Açıklama |
|---|---|
| `GET /devices?site_id=&status=&search=` | Cihaz listesi |
| `GET /devices/{id}` | Cihaz detayı (envanter, uyumluluk, patch durumu) |
| `POST /devices/{id}/retire` | Cihazı emekliye ayır |
| `GET /devices/{id}/software` | Yazılım listesi |
| `POST /enrollments` | Enrollment kodu üret |
| `GET /groups`, `POST /groups` | Dinamik grup tanımları |

### Politikalar
| Metot ve yol | Açıklama |
|---|---|
| `GET /policies`, `POST /policies` | Politika listesi/oluşturma |
| `PUT /policies/{id}` | Yeni sürüm yayınla |
| `POST /policies/{id}/assign` | Hedef atama (site/grup/cihaz) |
| `GET /policies/{id}/compliance` | Uyumluluk özeti |

### Patch ve yazılım
| Metot ve yol | Açıklama |
|---|---|
| `GET /patches?severity=&os=` | Patch kataloğu |
| `POST /patch-scans` | Tarama görevi başlat |
| `POST /patch-deployments` | Dağıtım başlat (dalga planı ile) |
| `GET /patch-deployments/{id}` | Dağıtım ilerlemesi |
| `POST /packages` (multipart) | Paket yükleme |
| `POST /software-deployments` | Yazılım dağıtım görevi |

### ITSM
| Metot ve yol | Açıklama |
|---|---|
| `GET /tickets?status=&priority=&assignee=` | Ticket listesi |
| `POST /tickets` | Ticket oluştur |
| `GET /tickets/{id}` | Ticket detayı + history |
| `PATCH /tickets/{id}` | Durum/atama/güncelleme |
| `POST /tickets/{id}/comments` | Yorum ekle |
| `POST /tickets/{id}/approve` | Onay |
| `GET /sla/policies`, `GET /catalog/items` | SLA ve katalog |

### İzleme, SIEM, güvenlik
| Metot ve yol | Açıklama |
|---|---|
| `GET /monitoring/nodes`, `GET /monitoring/alarms` | İzlenen node'lar ve alarmlar |
| `POST /siem/search` | Log arama (OpenSearch DSL) |
| `GET /siem/incidents`, `PATCH /siem/incidents/{id}` | SIEM incident workbench |
| `GET /vulnerabilities?severity=` | Zafiyet listesi |
| `POST /pam/sessions` | Ayrıcalıklı oturum isteği |
| `GET /audit-events?actor=&action=` | Denetim kayıtları |

### Remote
| Metot ve yol | Açıklama |
|---|---|
| `POST /remote/sessions` | Oturum başlat (cihaz onayı beklenir) |
| `GET /remote/sessions/{id}` | Oturum durumu |
| `DELETE /remote/sessions/{id}` | Oturumu sonlandır |

WebSocket (konsol): `wss://lms.kurum.local/api/v1/ws` — canlı ticket güncellemeleri, alarm ve görev ilerlemesi.

### Uygulamada eklenen yönetici uçları

Ayrıntılı yol listesi kodda `internal/svc/*/service.go` içindedir; `internal/svc/apigw/service.go` hangi yolun dışarı açıldığını belirler.

| Uç | Amaç |
|---|---|
| `POST /auth/login`, `/auth/mfa`, `/auth/refresh`, `/auth/logout`, `GET /auth/oidc/start` | Oturum |
| `/sync-sources`, `/roles`, `/permissions`, `/users/{id}/reset-mfa` | Kimlik yönetimi |
| `/patch-feeds`, `POST /patches` | Yama katalog kaynakları (MSRC, APT, JSON) ve elle ekleme |
| `/catalog/items`, `/sla/policies`, `/sla/calendars`, `/teams`, `/automation-rules`, `/approvals` | Destek ayarları |
| `/siem/sources`, `/siem/parse-profiles`, `/siem/threat-feeds`, `POST /siem/ingest` | Log kaynakları |
| `/pam/remote-policy`, `GET /remote/sessions/{id}/recording` | Uzak oturum kuralı ve kayıt izleme |
| `/dex/surveys`, `/dex/survey-responses` (oturumsuz) | Çalışan anketleri |
| `GET /audit-events/verify` | Denetim zinciri bütünlüğü |

## 4. Servisler arası event sözleşmesi (Kafka)

Konu adlandırma: `<domain>.<entity>.<past_tense>` veya `<domain>.<entity>.<state>`.

| Konu | Üreten | Tüketen | Ana alanlar |
|---|---|---|---|
| `endpoint.enrolled` | endpoint-core | itsm (hoş geldin ticket'ı), reporting | device_id, hostname, site_id |
| `endpoint.inventory.updated` | endpoint-core | asset (senkron), reporting | device_id, changed_fields |
| `endpoint.compliance.changed` | endpoint-core | notification, itsm | device_id, policy_id, state |
| `endpoint.health` | agent-gateway | monitoring, reporting | device_id, last_seen_at |
| `patch.scan.completed` | patch-service | vulnerability, reporting | scan_id, device_count, missing_count |
| `patch.deployment.updated` | patch-service | notification, itsm | deployment_id, progress |
| `software.deployment.completed` | software-deploy | reporting | task_id, success_ratio |
| `itsm.ticket.created` | itsm | notification, reporting | ticket_id, type, priority |
| `itsm.sla.breached` | itsm | notification | ticket_id, sla_type |
| `siem.alert.raised` | siem | itsm (incident → ticket köprüsü), notification | incident_id, severity, risk_score |
| `vuln.found` | vulnerability | patch (remediation görevi), itsm | device_id, cve_id, cvss |
| `edr.threat.detected` | edr | siem, itsm, notification | device_id, threat_type, severity |
| `identity.user.updated` | identity | tüm servisler (cache tazeleme) | user_id, fields |
| `remote.session.ended` | remote | audit, pam | session_id, duration_sec, recorded |

Event şeması: JSON Schema ile version'lanır (`schemas/` klasörü uygulanacak kodda). Partition key: `device_id` veya `ticket_id` gibi aggregate id — aynı cihaza ait olayların sıralı işlenmesi için.

## 5. Distribution node API

| Metot ve yol | Açıklama |
|---|---|
| `GET /health` | Node sağlık durumu |
| `POST /content/token` (mTLS) | Merkezden içerik listesi/replikasyon isteği |
| `GET /content/{hash}` (LAN, agent) | Cache'lenmiş içeriği sun (hash doğrulamalı) |
| `POST /report` | Cache durumu, disk kullanımı raporu |

## 6. Dış entegrasyonlar

| Sistem | Yön | Protokol |
|---|---|---|
| Active Directory / LDAP | Çift yönlü senkron | LDAPS 636 |
| Microsoft Entra ID | SSO + kullanıcı senkronu | OIDC / Graph API |
| Microsoft Update Catalog | Patch metadata | HTTPS feed |
| Apple SUS / AutoPkg | macOS patch metadata | HTTPS |
| Linux repoları (Ubuntu/Debian/RHEL) | Metadata | APT/YUM repomd |
| Üçüncü parti uygulama tanımları | Patch metadata | HTTPS (vendor feed) |
| Slack / Teams / e-posta | Bildirim | Webhook / SMTP |
| SIEM forward (dış SOC) | Log/alert gönderimi | Syslog/CEF/HTTPS |
| Apple Business Manager / Android Enterprise | MDM token | HTTPS API |
