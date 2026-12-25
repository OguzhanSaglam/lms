# 09 — Kurulum Adımları

İki kurulum yolu vardır. Aynı imaj ve aynı kod çalışır; fark yüksek erişilebilirliktir.

| | Tek sunucu (Compose) | Kubernetes (Helm) |
|---|---|---|
| Ne zaman | Pilot ve 200 cihaza kadar | 200+ cihaz ya da kesintiye tahammül yoksa |
| Süre | Yarım saat | Altyapıya göre 1–3 gün |
| Yedeklilik | Yok, sunucu durursa sistem durur | Servis başına en az 2 kopya |

## 1. Tek sunucu kurulumu

Gerekenler: Ubuntu 22.04+ ya da Debian 12, 4 çekirdek, 16 GB bellek, 200 GB disk, Docker Engine ve Compose eklentisi. Sunucu; imaj ve paket indirmek için internete (Docker Hub, npm, Go modülleri) çıkabilmelidir.

1. **DNS:** `lms.kurum.local` (konsol) ve `agent.kurum.local` (cihazlar) kayıtlarını sunucunun IP adresine yönlendirin.
2. **Güvenlik duvarı:** 443 (konsol) ve 8443 (cihazlar) açık olsun. Log alacaksanız 514 ve 6514'ü yalnızca iç ağa açın.
3. **Kurulum:**

```bash
cd infra
LMS_LANG=tr ./install.sh lms.kurum.local agent.kurum.local admin@kurum.local
```

4. `https://lms.kurum.local` adresini açın. Parola `infra/.env` içindeki `BOOTSTRAP_ADMIN_PASSWORD` satırındadır. İlk girişte telefonunuza iki adımlı doğrulama tanımlarsınız.
5. `infra/secrets` klasörünü güvenli bir yere yedekleyin. Bu klasör kaybolursa kasadaki parolalar açılamaz ve bütün cihazların yeniden kaydı gerekir. `ca-key.pem` ve `update-key.pem` dosyalarını sunucuda tutmak yerine kasaya kaldırmanız önerilir; `ca-key.pem` yalnızca identity servisi için sunucuda kalmak zorundadır.

Kurumsal sertifikanız varsa `infra/secrets/console.pem` ve `console-key.pem` dosyalarını onunla değiştirip `docker compose restart api-gateway siem` çalıştırın.

**Güncelleme:** yeni sürümün dosyalarını aynı klasöre açın, `./install.sh` komutunu yeniden çalıştırın. Şema değişiklikleri kendiliğinden uygulanır. **Geri alma:** eski sürümün imajıyla başlatın; gerekirse `docker compose run --rm <servis> migrate down <servis>`.

**Yedek:** her gece `docker compose exec -T postgres pg_dumpall -U postgres | gzip > yedek.sql.gz` ve `minio-data` birimi. Geri yüklemeyi en az bir kez deneyin.

## 2. Kubernetes kurulumu

1. **Altyapı** (chart'a dahil değildir): PostgreSQL 16 (Patroni ya da yönetilen), Redis 7, Kafka 3.8+ (3 broker), OpenSearch 2.x, S3 uyumlu depo, ClamAV. Adreslerini `values` dosyasına yazın.
2. **İmaj:** `docker build -t registry.kurum.local/lms:1.0.0 . && docker push registry.kurum.local/lms:1.0.0`
3. **Veritabanları:** `infra/init-databases.sh` her servis için ayrı kullanıcı ve veritabanı açar; `LMS_DATABASES` listesi `infra/docker-compose.yml` içindedir.
4. **Anahtarlar ve secret'lar:**

```bash
CONSOLE_HOSTS=lms.kurum.local AGENT_HOSTS=agent.kurum.local lms init secrets
kubectl create namespace lms
kubectl -n lms create secret generic lms-app      --from-env-file=secrets/app.env
kubectl -n lms create secret generic lms-pam      --from-env-file=secrets/pam.env
kubectl -n lms create secret generic lms-identity --from-env-file=secrets/identity.env   # + BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD
kubectl -n lms create secret generic lms-pki      --from-file=secrets/ca.pem --from-file=secrets/ca-key.pem --from-file=secrets/gateway.pem \
  --from-file=secrets/gateway-key.pem --from-file=secrets/console.pem --from-file=secrets/console-key.pem
kubectl -n lms create secret tls lms-tls --cert=fullchain.pem --key=privkey.pem
```

   `app.env` içindeki veritabanı, Redis ve S3 parolalarını kendi altyapınızın değerleriyle değiştirin. Üretimde Sealed Secrets ya da External Secrets önerilir.

5. **Kurulum:** `helm install lms infra/helm/lms -n lms -f production.yaml`
6. `agent-gateway-public` servisinin IP adresini `agent.kurum.local` kaydına yazın. Bu trafik mTLS'dir: önüne TLS sonlandıran bir yük dengeleyici **koymayın**.

## 3. Kurumsal giriş ve roller

1. **Entra ID / Keycloak:** OIDC uygulaması açın, yönlendirme adresi `https://lms.kurum.local/api/v1/auth/oidc/callback`. `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` değerlerini verin. Kullanıcıyı konsolda parolasız ekleyin; ilk girişte hesabı eşleşir.
2. **Active Directory:** Ayarlar > Dizin > Dizin bağla. Yalnızca `ldaps://` kabul edilir. Dizinde kapatılan ya da silinen kullanıcının açık oturumları hemen kesilir.
3. **Roller:** admin, technician, helpdesk, security, viewer, auditor, user hazır gelir; Ayarlar > Roller'den yenisi eklenir. Rol; tüm kurum, tek şube ya da tek grup kapsamıyla verilir.

## 4. Agent dağıtımı

1. **Derleyin ve imzalayın:** `infra/build-agents.sh 1.0.0` (Go 1.26 gerekir). Çıktı: Windows, Linux ve macOS dosyaları, imzaları ve `ca.pem`.
2. Windows'ta "bilinmeyen yayıncı" uyarısı almamak için dosyayı kurumun kod imzalama sertifikasıyla imzalayın (`signtool`). Güncelleme imzasını (`.sig`) bu adımdan **sonra** yeniden üretin: `lms sign-agent infra/secrets/update-key.pem <dosya> <sürüm> windows/amd64`
3. Konsolda Cihazlar > Cihaz ekle ile kod üretin; toplu dağıtımda aynı kod birden çok cihazda kullanılabilir.
4. **Cihazda (yönetici olarak):** `lms-agent install --server https://agent.kurum.local:8443 --ca ca.pem --code KOD`. GPO, SCCM ya da Intune ile sessizce çalıştırılabilir.
5. **Agent güncelleme:** Yazılım > Paket yükle > "LMS Agent sürümü" ile dosyayı ve imzasını yükleyip dağıtın. Yeni sürüm sunucuya bağlanamazsa agent eskisine kendiliğinden döner.
6. **Şube içerik sunucusu** (15+ cihazlı şubeler): "Şube içerik sunucusu" türünde kod üretin.

```bash
docker build --target lms-node -t lms-node .
docker run -d --name lms-node --restart unless-stopped -p 8384:8384 -v lms-node:/var/lib/lms-node -v $PWD/ca.pem:/ca.pem:ro lms-node \
  -server https://agent.kurum.local:8443 -ca /ca.pem -code KOD -lan-url https://dn-izmir.kurum.local:8384 -quota-gb 200
```

7. Önce 10 cihazlık pilot grupla başlayın.

## 5. Politika ve ilk görevler

1. Temel politikaları oluştur: parola politikası, ekran kilidi, disk şifreleme durumu raporu, güvenlik duvarı durumu.
2. Patch tarama görevini pilot gruba çalıştır; uyumluluk raporunu gözden geçir.
3. İlk yazılım paketini pilot gruba dağıt (örn. 7-Zip güncellemesi).
4. Her şey stabilse dalga dalga yaygınlaştır (Faz 1 kabul kriteri, `08-YOL-HARITASI.md`).

## 6. SIEM ve izleme bağlantıları (Faz 4)

1. Log kaynaklarını yönlendir: firewall, ağ cihazı ve sunucular syslog ile (514 ya da TLS 6514); uygulamalar Güvenlik olayları > Kaynaklar'dan alınan anahtarla HTTP ile. Windows olay günlükleri için Winlogbeat/NXLog JSON çıktısını HTTP girişine verin.
2. Syslog portlarını internete açma.
3. Hazır korelasyon kuralları kurulumla gelir; test olaylarıyla doğrula.
4. Monitoring: IP aralığı keşfi çalıştır, kritik node'lara template ata.

## 7. Doğrulama kontrol listesi

- [ ] Konsola kurumsal hesap + MFA ile giriş yapılabiliyor
- [ ] Pilot cihaz enrollment + ilk envanter başarılı
- [ ] Cihaz sertifikası yenilemesi çalışıyor (kısa süreli test sertifikasıyla dene)
- [ ] Distribution node içerik cache'i çalışıyor (şube LAN trafiğini izle)
- [ ] Patch tarama pilot grupta sonuç üretiyor
- [ ] Yazılım dağıtımı pilot grupta başarılı
- [ ] Audit kaydı her admin işleminde oluşuyor
- [ ] Yedek geri yükleme testi yapıldı (restore tatbikatı)
- [ ] Agent-gateway'de sahte sertifikayla gelen istek reddediliyor
- [ ] SIEM test olayı incident üretiyor
