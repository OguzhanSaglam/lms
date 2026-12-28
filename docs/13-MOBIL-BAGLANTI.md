# 13 — iPhone ve Android bağlantısı

Telefonlar agent'la değil, Apple'ın ve Google'ın kendi yönetim protokolleriyle yönetilir. Bunun için kurumunuzun Apple'dan bir sertifika, Google'dan bir kurumsal kayıt alması gerekir. İkisi de kurum adına verilir; LMS ile birlikte gelmez.

## 1. İkisi için ortak koşullar

- Konsol adresi (`PUBLIC_URL`) internetten erişilebilir olmalı ve **herkesçe tanınan bir sertifika** (örneğin Let's Encrypt) kullanmalıdır. Telefonlar kurulumun ürettiği iç sertifikaya güvenmez.
- Sunucu dışarıya şu adreslere 443 portundan çıkabilmelidir: `api.push.apple.com`, `androidmanagement.googleapis.com`, `oauth2.googleapis.com`.
- Bağlantıyı kuran hesabın yetkisi bütün kurumu kapsamalıdır (`mdm.manage`).

## 2. iPhone ve iPad

Apple, anlık bildirim sertifikası isteğinin bir **MDM üreticisi sertifikasıyla** imzalanmasını şart koşar. Kendi sunucusunu işleten bir kurum bu üretici rolünü de kendisi üstlenir.

1. Apple Developer hesabınızda "MDM CSR" seçeneğini açtırın. MicroMDM belgesi bunun için Enterprise Developer hesabı gerektiğini yazar; başvuruyu Apple değerlendirir.
2. Üretici sertifikasını alın ve bildirim sertifikası isteğini onunla imzalayın. Bu adımı `mdmctl` aracı yapar: [MicroMDM başlangıç belgesi](https://github.com/micromdm/micromdm/blob/v1.8.0/docs/user-guide/quickstart.md).
3. İmzalı isteği [identity.apple.com/pushcert](https://identity.apple.com/pushcert) adresine yükleyip sertifikayı indirin. **Kişisel değil kurumsal bir Apple hesabı** kullanın: sertifika her yıl aynı hesapla yenilenir, başka hesapla yenilenirse bütün telefonların yeniden kaydı gerekir.
4. Konsolda Ayarlar > Mobil bağlantı > Sertifikayı yükle: sertifikayı ve özel anahtarı PEM olarak yapıştırın. Anahtar parolalıysa önce `openssl rsa -in PushCertificatePrivateKey.key -out push-key.pem` ile çözün.

Kendi imzalama aracınız varsa anahtarı LMS'e ürettirebilirsiniz: "Sertifika isteği indir" ile isteği alıp imzalayın; bu durumda sertifikayı yüklerken anahtar istenmez.

Sertifikanın bitmesine 30 gün kala konsol uyarır.

**Telefonun kaydı:** Mobil > Cihaz kaydet. Çalışan QR kodunu kamerayla okutur, inen profili Ayarlar'dan yükler. Bağlantı 24 saat geçerlidir ve tek cihazda çalışır.

## 3. Android

> **Önce kullanım koşulunu okuyun.** Google, Android Management API'yi başka kurumlara ürün sunan yönetim yazılımı üreticileri için açar ve yalnızca kurum içinde kullanılan çözümlere izin vermediğini yazar: [izin verilen kullanım](https://developers.google.com/android/management/permissible-usage). Başlangıç kotası 500 cihazdır ve gerekçe ister. LMS'i yalnızca kendi kurumunuzda kullanacaksanız kayıttan önce Google'a yazıp onay alın.

1. [Google Cloud](https://console.cloud.google.com) üzerinde bir proje açın ve **Android Management API**'yi etkinleştirin.
2. Bir servis hesabı oluşturup **Android Management User** rolünü verin, JSON anahtarını indirin.
3. Konsolda Ayarlar > Mobil bağlantı > Servis hesabını ekle: dosyanın içeriğini yapıştırın. LMS anahtarı hemen Google'da dener.
4. "Kurumsal kaydı başlat" düğmesi Google'ın sayfasını açar. Kurumun Google hesabıyla onaylayınca LMS'e geri dönersiniz. Bu bağlantı bir saat geçerlidir.

**Telefonun kaydı:** Mobil > Cihaz kaydet. Kurum telefonu sıfırlanır, ilk ekranda boş alana altı kez dokunulur ve QR kodu okutulur. Kişisel telefonda bağlantı açılır; yalnızca iş profili yönetilir.

## 4. Neler yapılabilir

| | iPhone ve iPad | Android |
|---|---|---|
| Wi-Fi, e-posta, kısıtlama profili | Var | Var |
| VPN | IKEv2 profili | Seçilen VPN uygulaması kurulur, sürekli açık tutulabilir |
| Uygulama yükleme ve kaldırma | App Store; kullanıcı onaylar | Google Play; sessizce kurulur |
| Kilitleme, bilgileri yenileme | Var | Var |
| Ekran parolasını kaldırma ya da sıfırlama | Var | Var |
| Yeniden başlatma, kayıp modu | Yalnızca denetimli cihaz | Yalnızca kurum telefonu |
| Yönetimden çıkarma | Kurumun yükledikleri silinir | İş profili silinir; kurum telefonu tümüyle sıfırlanır |
| Uzaktan silme | Var | Kişisel telefonda yalnızca iş profili |

## 5. Sınırlar

- **Gerçek telefonla sınanmadı.** Bağlayıcı; Apple'ın ve Google'ın yayımladığı protokol tanımlarına göre yazıldı ve benzetilmiş telefonlarla sınandı. Yaygınlaştırmadan önce her modelden birer telefonla deneyin.
- Apple Business Manager ile otomatik kayıt ve toplu uygulama lisansı (VPP) yoktur. Denetimli kip için telefonu Apple Configurator ile hazırlamak gerekir.
- Servis hesabı anahtarı, bildirim sertifikasının anahtarı ve telefon sertifikalarını imzalayan anahtar veritabanında şifreli durur.
