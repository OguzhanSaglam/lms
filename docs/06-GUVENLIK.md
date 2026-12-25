# 06 — Güvenlik Mimarisi

## 1. Tehdit modeli özeti

Korunan varlıklar: 2.000 endpoint üzerindeki kontrol düzlemi (agent'lara komut gönderme yetkisi = filo büyüklüğünde yetki), kimlik bilgileri (PAM kasaları), log verisi, cihaz envanteri.

Ana tehditler: (a) sahte agent kaydı veya çalınan agent sertifikası ile filo kontrolü ele geçirme, (b) admin hesabı ele geçirme, (c) içerik dağıtımına kötü amaçlı paket enjekte etme, (d) log manipülasyonu ile izleri silme, (e) distribution node ele geçirme.

## 2. Kimlik ve yetkilendirme

- **Admin kimliği:** OIDC (Entra ID / Keycloak) + MFA zorunlu (TOTP/WebAuthn). Uygulama kendi kullanıcı deposunu da tutar ama birincil IdP dışsaldır.
- **Yetkilendirme:** RBAC + scope. Yetki kodları ince tanelidir (`endpoint.patch.deploy`, `pam.session.approve` gibi). Scope: global / site / grup. Bir İzmir şubesi teknisyeni yalnızca İzmir cihazlarına işlem yapabilir.
- **Agent kimliği:** mTLS cihaz sertifikası (ADR-02). Sertifika başına cihaz kimliği; token taşınmaz. İptal: CRL 1 saatte bir, agent-gateway'de kontrol. Sertifika süresi 1 yıl, sessiz yenileme.
- **Enrollment:** Tek kullanımlık kod (24 saat), kod başına maksimum cihaz sayısı sınırı (toplu dağıtımda grup kodu).
- **Servisler arası:** Her servis mTLS + JWT (kısa ömürlü, 5 dk) ile konuşur. Service mesh yoksa bile (nginx/envoy sidecar) mTLS uygulanır.

## 3. Ağ güvenliği

- Tüm agent bağlantıları outbound; endpoint'e inbound port yok. Agent-gateway internete açık olabilir (roaming cihazlar için) ancak mTLS + sertifika iptal kontrolü + WAF ile korunur. Alternatif: VPN zorunluluğu (kurum politikasına göre).
- Konsol yalnızca kurumsal ağ/VPN veya ZTNA arkasından erişilir; internete doğrudan açılmaz.
- Distribution node yalnızca LAN'dan erişilir; merkezle mTLS, agent'larla LAN içinde TLS.
- SIEM DMZ gateway: Log360 desenindeki gibi reverse proxy; iç processor'lar internete açılmaz.
- Segmentasyon: K8s namespace'leri ve NetworkPolicy ile servisler birbirinden kısıtlı konuşur (örn. pam-service'e yalnızca remote-service ve api-gateway erişir).

## 4. Veri güvenliği

- **Encryption in transit:** Her yerde TLS 1.2+. Agent↔merkez mTLS.
- **Encryption at rest:** PostgreSQL TDE veya disk şifreleme; object storage SSE (AES-256); SIEM cold storage uygulama katmanında şifreli.
- **PAM kasaları:** Envelope encryption — her secret kendi DEK'i ile, DEK'ler KMS/HSM'deki KEK ile şifreli. Parola düz metin veritabanında asla bulunmaz.
- **İçerik bütünlüğü:** Tüm patch/paket içerikleri SHA-256 hash ile saklanır; agent indirme sonrası doğrular. Paketler ayrıca yayıncı imzası (varsa) ile doğrulanır. Merkez içerik deposuna yazma yalnızca patch/software servislerinin imzalı iş akışıyla olur.
- **Yedekler:** Şifreli, ayrı lokasyonda, 35 gün PITR.

## 5. Uygulama güvenliği

- OWASP ASVS seviyesi hedeflenir: girdi doğrulama, parameterized query, XSS/CSRF koruması (konsol), güvenlik header'ları (CSP, HSTS).
- Bağımlılık taraması CI'da (image scanning + SCA); kritik CVE'li image deploy edilemez.
- Agent ikili dosyaları imzalanır (Authenticode / codesign / GPG); agent kendi güncellemesinde imzayı doğrular.
- Rate limiting ve brute-force koruması tüm kimlik uçlarında.
- Dosya yükleme (paket deposu): tip doğrulama, malware taraması (ClamAV), izole alan.

## 6. Denetim ve gözlenebilirlik

- Tüm admin işlemleri `audit-service`'e append-only yazılır; audit veritabanına UPDATE/DELETE yetkisi hiçbir uygulama rolüne verilmez.
- Audit kayıtları SIEM'e forward edilir; SIEM kendi içinde de saklanır (çift kopya).
- Agent eylemleri (kurulum, script çalıştırma) cihaz bazında loglanır ve sunucuya raporlanır; "kim hangi cihaza ne kurdu" sorusu yanıtlanabilir.
- Remote oturumlar politikaya göre kaydedilir; kayıtlar PAM kasası gibi korunur.

## 7. Güvenli yapılandırma varsayılanları

| Konu | Varsayılan |
|---|---|
| Enrollment kodu geçerlilik | 24 saat, tek kullanımlık |
| Cihaz sertifika süresi | 1 yıl, otomatik yenileme |
| CRL yenileme | 1 saat |
| Admin oturum süresi | 8 saat (refresh token rotasyonu ile) |
| MFA | Tüm admin rollerinde zorunlu |
| Remote control | Kullanıcı onayı varsayılan; sessiz mod yalnızca politika + PAM onayı ile |
| Agent kaldırma | Yönetici PIN/parolası gerekir |
| Parola politikası | NIST 800-63B (uzunluk bazlı, karmaşıklık dayatmasız) |

## 8. Uyumluluk eşlemesi (özet)

| Gereksinim ailesi | Karşılık |
|---|---|
| ISO 27001 A.5/A.8 kontrolleri | Erişim kontrolü (RBAC+scope), kriptografi, loglama, yedekleme |
| KVKK / GDPR | Veri minimizasyonu (en son gerekli telemetri), saklama politikaları, kişisel veri içeren loglarda maskeleme seçenekleri |
| PCI DSS (varsa) | Patch SLA raporları, vulnerability yönetimi, audit trail |
| NIST CSF | Detect (SIEM/EDR), Respond (containment, ITSM), Protect (patch, MFA) |
