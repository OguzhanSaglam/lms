# 11 — Uygulama Durumu

Bu belge neyin çalıştığını, neyin nasıl sınandığını ve neyin **sınanmadığını** söyler. Canlıya almadan önce 2. ve 3. bölümü okuyun.

Sınamaların üçü GitHub üzerinde her gönderimde yeniden çalışır: [sunucu ve konsol](https://github.com/OguzhanSaglam/lms/actions/workflows/ci.yml), [Windows ve macOS agent](https://github.com/OguzhanSaglam/lms/actions/workflows/native.yml), [tam kurulum](https://github.com/OguzhanSaglam/lms/actions/workflows/install.yml).

## 1. Çalışan ve sınanan

| Alan | Nasıl sınandı |
|---|---|
| **Tek sunucu kurulumu** | `install.sh`, `Dockerfile` ile derlenen imajla ve gerçek Kafka 3.8, OpenSearch 2.17, S3 deposu ve ClamAV ile. Cihaz kaydı, paket dağıtımı, EICAR taraması ve log arama denenir; Kafka, OpenSearch ve Redis çalışırken yeniden başlatılır, görev ve log kaybolmaz |
| **Kubernetes** | Helm ile gerçek bir kümeye (kind) kurulum ve sürüm yükseltme; aynı denemeler |
| **Windows agent** | Windows Server 2022, Windows Server 2025 ve Windows 11 (ARM64) makinelerinde MSI ile kurulum. Aşağıdaki 12 adım |
| **macOS agent** | macOS 15 (Intel ve Apple silicon) ve macOS 26 (Apple silicon) makinelerinde PKG ile kurulum. Aynı 12 adım |
| Giriş: parola + iki adımlı doğrulama, kurumsal giriş (OIDC), LDAP eşitleme | Tarayıcı; taklit OIDC sağlayıcı; gerçek OpenLDAP sunucusu |
| Linux agent: kayıt, envanter, paket kurma/kaldırma, kendini güncelleme, kayıttan çıkma | Gerçek `.deb` paketleri; indirme sırasında süreç öldürme; içeriği yolda bozma |
| Ağdan yalıtma (Linux) | Ayrı ağ ad alanında gerçek nftables ve gerçek dinleyiciler |
| Uzaktan destek (Linux/X11): onay, ekran, fare, kayıt, kayıt izleme | Sanal ekran + tarayıcı |
| Paket yükleme, zararlı taraması, nesne deposu | Gerçek S3 deposu (versitygw), gerçek ClamAV ve EICAR test dosyası |
| Şube içerik sunucusu | 50 cihaz aynı paketi istedi, merkezden 1 indirme yapıldı |
| Yama dalgaları, durdurma, zafiyetten düzeltmeye, SLA, onay zinciri, SIEM korelasyonu, PAM, EDR, DLP, DEX, MDM, raporlar, bildirimler | Uçtan uca testler (`internal/e2e`), gerçek PostgreSQL ve Redis |
| iPhone ve Android bağlayıcısı | Benzetilmiş telefonlarla kayıt, sertifika, profil, uygulama, komut ve silme. İletiler Apple'ın ve Google'ın yayımladığı protokol tanımlarıyla karşılaştırıldı (geliştirme makinesinde) |
| Konsolun bütün sayfaları | `console/e2e/smoke.mjs`, masaüstü ve telefon genişliğinde |

**Windows ve macOS'ta sınanan 12 adım:** kurulum ve servis, envanter, politika, yazılım kurma ve kaldırma, sistem güncellemeleri, tehdit algılama ve süreç sonlandırma, yerel yönetici parolasını değiştirme, USB engelleme, uzak ekran (izin isteme, görüntü, fare ve klavye), ağdan yalıtma, agent'ın kendini güncellemesi, kayıttan çıkma ve kaldırma. Makineler sanaldır: gerçek bir USB bellek takılmadı; macOS'ta USB, harici disk görüntüsüyle denendi. macOS ekran izni, kullanıcının Sistem Ayarları'nda verdiği iznin yerine sınama makinesinde kayıtla verildi.

Sayılar ve güvenlik senaryoları: `12-YUK-GUVENLIK-TESTI.md`.

## 2. Yazıldı, gerçek ortamında sınanmadı

| Konu | Durum | Canlıdan önce |
|---|---|---|
| **Gerçek iPhone ve Android** | Bağlayıcı yazıldı, gerçek telefonla denenmedi | Apple sertifikası ve Google kaydı kurumunuz adına alınır: `13-MOBIL-BAGLANTI.md`. Google'ın kurum içi kullanım koşulunu okuyun |
| **Windows 10, Intel/AMD Windows 11** | Aynı MSI ve aynı kod; bu sürümlerde ayrıca denenmedi | Pilot gruba bu sürümlerden birer cihaz koyun |
| **Agent paketlerinin imzası** | MSI ve PKG imzasızdır; Windows ve macOS elle kurulumda uyarı gösterir | Kurumunuzun kod imzalama sertifikasıyla imzalayın (`09-KURULUM-ADIMLARI.md` §4) |
| **Kubernetes girişi ve yedekli altyapı** | Küme sınamasında bağlantı doğrudan servislere yapıldı; ingress, çok kopyalı Kafka ve PostgreSQL denenmedi | Kendi kümenizde ingress'i ve bir düğümün kapanmasını deneyin |
| **Entra ID, Active Directory, MSRC, KEV/EPSS, SMTP, Teams/Slack** | Gerçek servislere bağlanılmadı | Her birini kendi hesabınızla bir kez deneyin |

## 3. Yok

| Konu | Not |
|---|---|
| Apple Business Manager ile otomatik kayıt, toplu uygulama lisansı (VPP) | Telefonlar QR kodla tek tek kaydedilir |
| Apple silicon'da macOS sürümünü uzaktan yükseltme | Apple bunu yalnızca kullanıcıya ya da Mac'i kaydeden bir MDM'e açar; agent kullanıcıya bildirim gösterir. Safari gibi sistem dışı güncellemeler kurulur |
| Wayland oturumlarında ekran paylaşımı | Yalnızca X11 |
| Çekirdek düzeyinde EDR algılayıcısı (ETW, minifilter, eBPF) | Süreçler birkaç saniyede bir taranır; çok kısa ömürlü süreç kaçabilir. Antivirüs yerine geçmez |
| WMI ve Microsoft 365 log bağlayıcıları | Windows logları Winlogbeat/NXLog ile HTTP girişine verilir |
| Parola sıfırlama portalı (SSPR), işletim sistemi kurulumu, ZTNA, çok kiracılılık | Yol haritasında |
| Dış sızma testi | Canlıya almadan önce bağımsız bir ekibe yaptırın |

## 4. Geliştirme

```bash
go test ./...                                  # LMS_TEST_PG ve LMS_TEST_REDIS tanımlıysa uçtan uca testler de çalışır
cd console && npm ci && npm run build && cd ..
go run ./cmd/lms-dev -pg postgres://postgres@localhost/postgres -redis redis://localhost:6379/0
```

`lms-dev` bütün servisleri tek süreçte açar; Kafka ve S3 yerine süreç içi karşılıkları kullanır, üretim için değildir.

| Klasör | İçerik |
|---|---|
| `cmd/lms` | Sunucu (bütün servisler), `init`, `migrate`, `sign-agent` |
| `cmd/lms-agent`, `internal/agent` | Uç nokta agent'ı |
| `cmd/lms-node`, `internal/node` | Şube içerik sunucusu |
| `cmd/lms-load` | Yük üreteci |
| `internal/svc/<servis>` | Servis kodu ve veritabanı şeması |
| `internal/platform` | Ortak çekirdek: HTTP, yetki, olay hattı, şifreleme |
| `console` | Web konsolu (React) |

**Diller.** Konsolda metinler Türkçe yazılır (`tx('…')`), İngilizceleri `console/src/en.ts` içindedir; `npm run i18n` eksikleri gösterir. Sunucunun hata iletileri `Accept-Language` başlığına, veritabanına yazılan hazır metinler `LMS_LANG` değerine göre seçilir (`internal/platform/i18n.go`). `LMS_LANG` ilk açılıştan önce belirlenmelidir; sonradan değiştirmek kayıtlı metinleri çevirmez.

Not: `go.mod` içindeki `replace` satırları `golang.org/x` ve benzeri modülleri GitHub aynalarından alır; geliştirme ortamında Go modül vekili kapalıydı. İsterseniz bu satırları silip `go mod tidy` çalıştırarak standart yola dönebilirsiniz.
