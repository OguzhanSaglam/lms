# 04 — Veri Modeli

Veritabanı: PostgreSQL 16 (servis başına ayrı database). Bu doküman çekirdek tabloları, anahtar ilişkileri ve saklama politikalarını tanımlar. Alan detayları her servisin migration dosyalarında yaşar; burası mimari seviyede sözleşmedir.

## 1. Genel ilkeler

- Her tabloda `id` (UUID v7 — zaman sıralı), `created_at`, `updated_at` (timestamptz).
- Silme: soft-delete (`deleted_at`) — denetim ve geri alma için. SIEM/audit tabloları append-only.
- Çok kiracılılık hazırlığı: Çekirdek tablolarda `tenant_id` kolonu şimdiden vardır (MSP fazı için), tek kiracıda sabit değer taşır.
- JSONB: Envanter snapshot'ları, tarama sonuçları gibi şeması vendor'a göre değişen verilerde.
- Partitioning: Yüksek hacimli tablolar (audit_events, telemetry, scan_results) aylık partition.

## 2. identity-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `users` | id, username, email, display_name, source (local/ad/oidc), external_id, status, mfa_enabled | AD senkronu external_id ile eşler |
| `roles` | id, name, description | admin, technician, viewer, auditor, helpdesk |
| `permissions` | id, code (örn. `endpoint.patch.deploy`) | İnce taneli yetki kodu |
| `role_permissions` | role_id, permission_id | M:N |
| `user_roles` | user_id, role_id, scope_type (global/site/group), scope_id | Şube bazlı kısıt |
| `sessions` | id, user_id, refresh_token_hash, expires_at, ip, user_agent | |
| `enrollment_tokens` | id, code_hash, scope, expires_at, used_at, created_by | Tek kullanımlık, 24 saat geçerli |
| `device_certificates` | device_id, serial, not_before, not_after, status (active/revoked) | CA kayıtları |
| `sync_sources` | id, type (ldap/oidc), config (şifreli), last_sync_at, status | |
| `mfa_factors` | user_id, type (totp/webauthn), secret_encrypted, verified_at | |

## 3. endpoint-core

| Tablo | Ana alanlar | Not |
|---|---|---|
| `devices` | id, hostname, serial_number, device_type, os_type, os_version, status (active/offline/retired), site_id, last_seen_at, agent_version, certificate_serial | Cihaz kaydının tek kaynağı |
| `sites` | id, name, type (hq/branch/remote), distribution_node_id | Şube tanımı |
| `device_users` | device_id, user_id, last_logon_at, is_primary | Kim hangi cihazda |
| `inventory_snapshots` | device_id, captured_at, hardware_json, os_json | JSONB, son 10 snapshot saklanır |
| `device_software` | device_id, name, version, publisher, install_date, source | Güncel yazılım listesi (upsert) |
| `policies` | id, name, type (config/security/patch), version, definition_json, is_active | Sürümlemeli |
| `policy_assignments` | policy_id, target_type (site/group/ou/device), target_id | Kural bazlı atama |
| `device_policy_state` | device_id, policy_id, applied_version, state, last_applied_at, error | Uyumluluk hesabı buradan |
| `groups` | id, name, rule_json | Dinamik grup kuralları (örn. "OS=Win11 ve site=İzmir") |
| `group_members` | group_id, device_id | Periyodik yeniden hesaplama |

## 4. patch-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `patch_catalog` | kb_id/vendor_id, title, severity, cvss_score, affected_os, supersedes, release_date, content_hash | Vendor feed senkronu |
| `device_patch_state` | device_id, patch_id, state (missing/installed/failed/pending_reboot), detected_at, installed_at | Tarama sonuçları |
| `scan_jobs` | id, scope_json, started_at, finished_at, status, initiated_by | |
| `deployments` | id, patch_id(s), wave_no, target_count, success_count, status | Dalga bazlı dağıtım |
| `deployment_targets` | deployment_id, device_id, state, attempts, last_error | |

## 5. software-deploy

| Tablo | Ana alanlar | Not |
|---|---|---|
| `packages` | id, name, vendor, type (msi/pkg/deb/script) | |
| `package_versions` | package_id, version, content_hash, storage_key, install_args, uninstall_args, detection_rule_json | Object storage referansı |
| `deployment_tasks` | id, package_version_id, schedule_json, maintenance_window_json, reboot_policy | |
| `task_executions` | task_id, device_id, state, exit_code, log_storage_key, started_at, finished_at | |

## 6. itsm-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `tickets` | id, ticket_no (ör. INC-1042), type (incident/request/problem/change), title, description, priority, status, requester_id, assignee_id, team_id, device_id, sla_policy_id, due_at, resolved_at | Durum makinesi |
| `ticket_history` | ticket_id, changed_by, field, old_value, new_value, created_at | |
| `ticket_comments` | ticket_id, author_id, body, is_internal, created_at | |
| `sla_policies` | id, name, response_hours, resolution_hours, business_hours_calendar_id | |
| `sla_breaches` | ticket_id, sla_type, breached_at, notified | |
| `catalog_items` | id, name, description, form_schema_json, approval_chain_json | Talep kataloğu |
| `approvals` | id, ticket_id, approver_id, state, decided_at | |
| `automation_rules` | id, trigger_json, condition_json, action_json, is_active | |
| `technicians` / `teams` | id, name, member_ids | |

## 7. asset-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `assets` | id, asset_tag, name, type, status, device_id (nullable), user_id, site_id, purchase_date, warranty_end | |
| `asset_relationships` | from_asset_id, to_asset_id, relation_type (runs_on/depends_on/connected_to) | CMDB grafı |
| `licenses` | id, product, total_seats, used_seats (hesaplanır), expiry_date | |
| `license_assignments` | license_id, device_id/user_id, assigned_at | |

## 8. monitoring-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `monitored_nodes` | id, name, ip, type (server/switch/vm/app), template_id, poll_interval_sec, site_id, credentials_ref | Kimlik bilgileri vault'ta referanslanır |
| `metric_definitions` | node_id, metric_name, unit, threshold_warn, threshold_crit | |
| `alarms` | id, node_id, metric, severity, state (active/acked/cleared), first_seen_at, cleared_at | |
| `topology_edges` | from_node_id, to_node_id, relation | Ağ haritası |

Metrik zaman serileri ilişkisel tabloda tutulmaz; OpenSearch veya TSDB'de (VictoriaMetrics önerilir).

## 9. siem-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `log_sources` | id, name, type (syslog/wmi/api/agent), config_json, parse_profile_id | |
| `parse_profiles` | id, name, grok_pattern / parser_config | |
| `correlation_rules` | id, name, query_dsl, severity, mitre_tactics, is_active, scope_json (OU/user filtreleri) | |
| `incidents` | id, title, severity, risk_score, status, assigned_to, rule_id, first_seen_at, entities_json | Workbench kaydı |
| `incident_events` | incident_id, event_ref (OpenSearch doc id), occurred_at | |
| `threat_feeds` | id, name, url, last_sync_at, ioc_count | |
| `ueba_baselines` | entity_type, entity_id, metric, baseline_json, updated_at | |

Hot log verisi OpenSearch index'lerinde: `logs-YYYY.MM.DD` (günlük, ILM ile 30 gün hot → cold).

## 10. pam-service

| Tablo | Ana alanlar | Not |
|---|---|---|
| `vaults` | id, name, owner_id | |
| `secrets` | id, vault_id, name, type (password/key/cert), ciphertext, kek_id, rotation_policy_id, last_rotated_at | Envelope encryption; düz metin yok |
| `pam_sessions` | id, user_id, target_device_id, secret_id, state (requested/approved/active/ended), recording_key, started_at, ended_at | |
| `rotation_jobs` | secret_id, scheduled_at, state, last_error | |

## 11. Diğer servisler

| Servis | Tablolar (özet) |
|---|---|
| vulnerability | `vulnerabilities (cve_id, cvss, epss, severity)`, `device_vulnerabilities`, `vuln_scans` |
| edr | `threat_events (process/file/network telemetrisi özeti)`, `edr_incidents`, `containment_actions` |
| mdm | `mobile_devices`, `mobile_profiles`, `mobile_apps`, `mobile_commands (wipe/lock/locate)` |
| dex | `dex_samples (boot_time, app_launch_ms, crash_count...)`, `dex_scores_daily`, `surveys`, `survey_responses` |
| dlp | `dlp_policies`, `dlp_events (device_id, rule, action_taken, file_hash)` |
| remote | `remote_sessions (admin, device, started, ended, approved_by, recording_key)` |
| audit | `audit_events (actor, action, target_type, target_id, details_json, ip)` aylık partition |
| reporting | `report_definitions`, `report_schedules`, `report_runs` |

## 12. Saklama ve arşiv politikası

| Veri | Sıcak saklama | Sonra |
|---|---|---|
| SIEM hot log | 30 gün OpenSearch | Cold: object storage, sıkıştırılmış+AES-256, 1 yıl (uyumluluk gereği 3 yıl opsiyonu) |
| Envanter snapshot | Son 10 / cihaz | Eski snapshot silinir |
| Tarama sonuçları | 90 gün | Özet kalır, detay silinir |
| Audit event | 1 yıl online | Arşiv DB'ye taşınır |
| Ticket history | Süresiz (küçük hacim) | — |
| Telemetri (DEX/EDR ham) | 30 gün | Günlük agregaya indirgenir |
| Remote oturum kaydı | 90 gün | Politika ile silinir (KVKK/gizlilik) |
| Yedek | PostgreSQL WAL arşivi + günlük base backup | 35 gün point-in-time recovery |
