# 11 — Uygulama Durumu

Bu belge neyin çalıştığını, neyin nasıl sınandığını ve neyin **sınanmadığını** söyler. Canlıya almadan önce 2. ve 3. bölümü okuyun.

## 1. Çalışan ve sınanan

| Alan | Nasıl sınandı |
|---|---|
| Kurulum betiği, 20 servis, konsol HTTPS | `install.sh` gerçek Docker Compose ile çalıştırıldı; veritabanı ve Redis kesilip geri getirildi, servisler kendiliğinden toparlandı |
| Giriş: parola + iki adımlı doğrulama, kurumsal giriş (OIDC), LDAP eşitleme | Tarayıcı; taklit OIDC sağlayıcı; gerçek OpenLDAP sunucusu |
| Linux agent: kayıt, envanter, paket kurma/kaldırma, kendini güncelleme, kayıttan çıkma | Gerçek `.deb` paketleri; indirme sırasında süreç öldürme; içeriği yolda bozma |
| Ağdan yalıtma (Linux) | Ayrı ağ ad alanında gerçek nftables ve gerçek dinleyiciler |
| Uzaktan destek (Linux/X11): onay, ekran, fare, kayıt, kayıt izleme | Sanal ekran + tarayıcı |
| Paket yükleme, zararlı taraması, nesne deposu | Kaynaktan derlenmiş MinIO; gerçek ClamAV ve EICAR test dosyası |
| Şube içerik sunucusu | 50 cihaz aynı paketi istedi, merkezden 1 indirme yapıldı |
| Yama dalgaları, durdurma, zafiyetten düzeltmeye, SLA, onay zinciri, SIEM korelasyonu, PAM, EDR, DLP, DEX, MDM, raporlar, bildirimler | Uçtan uca testler (`internal/e2e`), gerçek PostgreSQL ve Redis |
| Konsolun bütün sayfaları | `console/e2e/smoke.mjs`, masaüstü ve telefon genişliğinde |

Sayılar ve güvenlik senaryoları: `12-YUK-GUVENLIK-TESTI.md`.

## 2. Yazıldı, gerçek ortamında sınanmadı

| Konu | Durum | Canlıdan önce |
|---|---|---|
| **Windows ve macOS agent** | Derleniyor, bu işletim sistemlerinde hiç çalıştırılmadı | Sanal makinede kayıt, yama taraması, MSI kurulumu, yalıtma ve uzak ekranı deneyin. En büyük belirsizlik budur |
| **Kafka** | Testler süreç içi Kafka taklidiyle yapıldı; compose ayarı gerçek imajla denenmedi | `install.sh` sonrası `docker compose ps` ile sağlığını, bir cihaz kaydıyla olay akışını doğrulayın |
| **OpenSearch** | Protokol taklit sunucuyla sınandı | Bir log kaynağı bağlayıp Log arama'yı deneyin |
| **`Dockerfile` ile çıkan imaj** | GitHub Actions'ta her gönderimde derleniyor, ama bu imajla tam kurulum denenmedi; kurulum testi aynı ikili dosya ve konsolla, farklı bir taban imajda yapıldı | İlk `install.sh` çalıştırması bunu sınar |
| **Kubernetes** | Helm şablonları Kubernetes 1.30 şemasıyla doğrulandı, kümeye kurulmadı | Test kümesinde kurun |
| **Entra ID, Active Directory, MSRC, KEV/EPSS, SMTP, Teams/Slack** | Gerçek servislere bağlanılmadı | Her birini kendi hesabınızla bir kez deneyin |

## 3. Yok

| Konu | Not |
|---|---|
| Apple MDM ve Android Enterprise protokolü | Mobil bölümü kayıt, profil ve komut akışını yönetir ama cihazla kendi basit protokolüyle konuşur. iPhone/Android yönetmek için Apple MDM sertifikası ve Google kurumsal kaydı alınıp bir bağlayıcı yazılmalıdır |
| macOS ekran paylaşımı, yerel yönetici parolası değişimi, USB engelleme | Apple izinleri ve imzalı uygulama gerektirir |
| Wayland oturumlarında ekran paylaşımı | Yalnızca X11 |
| Çekirdek düzeyinde EDR algılayıcısı (ETW, minifilter, eBPF) | Süreçler birkaç saniyede bir taranır; çok kısa ömürlü süreç kaçabilir. Antivirüs yerine geçmez |
| WMI ve Microsoft 365 log bağlayıcıları | Windows logları Winlogbeat/NXLog ile HTTP girişine verilir |
| Parola sıfırlama portalı (SSPR), işletim sistemi kurulumu, ZTNA, çok kiracılılık | Yol haritasında |
| Agent pencerelerinin İngilizcesi | Konsol ve sunucu metinleri Türkçe ve İngilizcedir; agent'ın çalışanın ekranında açtığı pencereler yalnızca Türkçedir |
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
