package agent

import (
	"fmt"
	"strings"
	"sync/atomic"
)

var english atomic.Bool

// Tr, agent komut satırı içindir.
func Tr(s string, args ...any) string { return tr(s, args...) }
func TrError(err error) string        { return trText(err.Error()) }

func langName() string {
	if english.Load() {
		return "en"
	}
	return "tr"
}

// SetLang, kullanıcıya ve sunucuya giden metinlerin dilini seçer: "en" ya da "tr". Dil, sunucunun LMS_LANG ayarından gelir.
func SetLang(l string) { english.Store(l == "en") }

// tr, Türkçe metni seçili dile çevirir; metnin Türkçesi aynı zamanda anahtardır.
func tr(s string, args ...any) string {
	if english.Load() {
		if v, ok := en[s]; ok {
			s = v
		}
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}

// trText, hazır bir iletiyi çevirir; "bağlam: ayrıntı" biçimindeki iletilerde parçaları ayrı çevirir.
func trText(s string) string {
	if !english.Load() {
		return s
	}
	if v, ok := en[s]; ok {
		return v
	}
	if a, b, ok := strings.Cut(s, ": "); ok {
		if v, ok := en[a]; ok {
			a = v
		}
		return a + ": " + trText(b)
	}
	return s
}

var en = map[string]string{
	"boş veri": "empty data",
	"program dosyasını silme (kurulum paketi siler)": "keep the program file (the installer removes it)",
	"%d dosya silindi.":                           "%d files removed.",
	"%s bilgisayarınıza bağlanmak istiyor.":       "%s wants to connect to your computer.",
	"%s kuruluyor.":                               "%s is being installed.",
	"%s süre sınırını aştı":                       "%s took too long",
	"%s yazılamadı":                               "%s could not be written",
	"--server ve --code gerekli":                  "--server and --code are required",
	"Agent güncelleme anahtarı olmadan derlenmiş": "This agent has no update key",
	"Apple Silicon bilgisayarda macOS sürümünü kullanıcı ya da MDM yükseltebilir; kullanıcıya bildirim gösterildi": "On Apple silicon only the user or an MDM can upgrade macOS. The user was notified",
	"Apple bu güncellemeyi bu cihaza sunmuyor": "Apple does not offer this update to this device",
	"Ayarlar okunamadı":                        "The settings could not be read",
	"Ağ yalıtılamadı":                          "The network could not be isolated",
	"BT destek":                                "IT support",
	"Bazı dosyalar silinemedi":                 "Some files could not be removed",
	"Bu kullanıcı cihazda yok":                 "This user does not exist on the device",
	"Bu süreç sonlandırılamaz":                 "This process cannot be ended",
	"CA sertifikası dosyası":                   "CA certificate file",
	"Cihaz kaydedildi: %s":                     "Device enrolled: %s",
	"Disk şifrelemesi (BitLocker) kapalı":      "Disk encryption (BitLocker) is off",
	"Disk şifrelemesi (FileVault) kapalı":      "Disk encryption (FileVault) is off",
	"Disk şifrelemesi kapalı":                  "Disk encryption is off",
	"Dosya ayarları okunamadı":                 "The file settings could not be read",
	"Dosya değiştirilemedi":                    "The file could not be replaced",
	"Ekran kilidi ayarlanamadı":                "The screen lock could not be set",
	"Ekran paylaşılamıyor: %s":                 "The screen cannot be shared: %s",
	"Eski sürüme geçiş reddedildi":             "Going back to an older version was refused",
	"Görev içeriği okunamadı":                  "The task could not be read",
	"Görevin süresi geçti":                     "The task has expired",
	"Güncelleme geçmişi okunamadı":             "The update history could not be read",
	"Güncelleme imzası geçersiz":               "The update signature is not valid",
	"Güncellemeler kuruldu. Bilgisayar 10 dakika içinde yeniden başlatılacak, çalışmanızı kaydedin.":              "Updates were installed. The computer restarts in 10 minutes. Save your work.",
	"Güncellemelerin tamamlanması için bilgisayarınızı uygun olduğunuzda yeniden başlatın.":                       "Restart your computer when you can to finish installing updates.",
	"Güvenlik duvarı ayarları yedeklenemedi":                                                                      "The firewall settings could not be backed up",
	"Güvenlik duvarı açılamadı":                                                                                   "The firewall could not be turned on",
	"Güvenlik duvarı eski hâline döndürülemedi":                                                                   "The firewall could not be restored",
	"Güvenlik duvarı kapalı":                                                                                      "The firewall is off",
	"Hangi paketin kaldırılacağı belirsiz; kaldırma parametresine paket kimliğini (ör. com.firma.uygulama) yazın": "It is not clear which package to remove. Put the package identifier (such as com.company.app) in the uninstall parameters",
	"Hesabın Secure Token'ı var; macOS eski parola olmadan değiştirmez. Bu iş için hiç oturum açılmamış ayrı bir yönetici hesabı kullanın": "The account has a Secure Token, and macOS does not change its password without the old one. Use a separate administrator account that nobody has signed in to",
	"KB numarası geçersiz":                "The KB number is not valid",
	"Koruma deseni geçersiz":              "The protection pattern is not valid",
	"Koruma kuralı okunamadı":             "The protection rule could not be read",
	"Kullanıcı adı geçersiz":              "The user name is not valid",
	"Kullanıcı adı ya da parola geçersiz": "The user name or password is not valid",
	"Kullanıcı ekran kaydına izin vermeli: Sistem Ayarları > Gizlilik ve Güvenlik > Ekran ve Sistem Ses Kaydı > lms-agent": "The user has to allow screen recording: System Settings > Privacy & Security > Screen & System Audio Recording > lms-agent",
	"Kurulum başarılı göründü ama tespit kuralı doğrulamadı":                                                               "The installation seemed to work, but the detection rule did not confirm it",
	"LMS uç nokta yönetimi": "LMS endpoint management",
	"Linux paket güncellemesi otomatik geri alınamaz; önceki sürümü yazılım dağıtımıyla kurun": "A Linux package update cannot be undone automatically. Deploy the earlier version as software",
	"Neden: %s":                                      "Reason: %s",
	"Oturum kaydedilecek.":                           "The session will be recorded.",
	"Paket imzası doğrulanamadı":                     "The package signature could not be verified",
	"Paket kimliği geçersiz":                         "The package identifier is not valid",
	"Parola değiştirilemedi":                         "The password could not be changed",
	"Parola uzunluğu ayarlanamadı":                   "The password length could not be set",
	"Parola uzunluğu kuralı yazılamadı":              "The password length rule could not be written",
	"Politika içeriği okunamadı":                     "The policy could not be read",
	"Politikalar kaldırıldı, cihaz kaydı kapatıldı.": "Policies were removed and the device was unenrolled.",
	"Reddet":                        "Decline",
	"Servis kuruldu ve başlatıldı.": "The service was installed and started.",
	"Sistem Ayarları > Genel > Yazılım Güncelleme bölümünden macOS %s sürümünü kurun.": "Install macOS %s in System Settings > General > Software Update.",
	"Sürüm %s":                           "Version %s",
	"Sürüm zaten %s":                     "Already on version %s",
	"Sürüm: %s\nCihaz: %s\nSunucu: %s\n": "Version: %s\nDevice: %s\nServer: %s\n",
	"USB birimi çıkarılamadı":            "The USB drive could not be ejected",
	"Uzaktan destek":                     "Remote support",
	"X11 oturumu yok (Wayland'da XWayland ya da portal gerekir)":                                                                           "There is no X11 session (Wayland needs XWayland or a portal)",
	"Yalnızca izleyebilirsiniz. Denetim için kullanıcı izin vermeli: Sistem Ayarları > Gizlilik ve Güvenlik > Erişilebilirlik > lms-agent": "You can only view the screen. To control it, the user has to allow it: System Settings > Privacy & Security > Accessibility > lms-agent",
	"Yama kataloğu alınamadı":  "The patch catalogue could not be fetched",
	"Yazılım kurulumu":         "Software installation",
	"Yeniden başlatma gerekli": "Restart needed",
	"Yönetim sunucusunun adresi çözülemedi; cihaz erişilemez kalmasın diye yalıtılmadı": "The address of the management server could not be resolved. The device was not isolated, so that it stays reachable",
	"Zaten kurulu değil.":                                 "It was not installed.",
	"Zaten kurulu.":                                       "Already installed.",
	"agent bu görevi tanımıyor":                           "the agent does not know this task",
	"agent-gateway adresi, ör. https://agent.kurum.local": "agent gateway address, such as https://agent.example.com",
	"açık bir masaüstü oturumu yok":                       "nobody is signed in to the desktop",
	"beklenen sürüm %s, çalışan %s":                       "expected version %s, running %s",
	"bilinmeyen komut":                                    "unknown command",
	"bu cihaz zaten kayıtlı; önce 'lms-agent uninstall' çalıştırın": "this device is already enrolled; run 'lms-agent uninstall' first",
	"bu işletim sisteminde desteklenmiyor":                          "not supported on this operating system",
	"cihaz kayıtlı değil":                                           "the device is not enrolled",
	"ekran yakalama başlatılamadı":                                  "screen capture could not be started",
	"geçersiz içerik kimliği":                                       "invalid content identifier",
	"hata":                                                          "error",
	"indirme %d":                                                    "download failed with status %d",
	"içerik hash'i uyuşmuyor":                                       "the content hash does not match",
	"kayıt kodu":                                                    "enrolment code",
	"kullanıcı oturumuna erişilemedi":                               "the user session could not be reached",
	"kullanım: lms-agent install --server URL --code KOD [--ca ca.pem] | run | uninstall | status": "usage: lms-agent install --server URL --code CODE [--ca ca.pem] | run | uninstall | status",
	"macOS güncellemesi gerekli":                       "macOS update needed",
	"macOS güncellemesi geri alınamaz":                 "a macOS update cannot be undone",
	"paket yöneticisi bulunamadı":                      "no package manager was found",
	"servis durdurulamadı":                             "the service could not be stopped",
	"sunucu %d: %s":                                    "server %d: %s",
	"sunucunun verdiği sertifika anahtarla eşleşmiyor": "the certificate from the server does not match the key",
	"sunucuya ulaşılamadı":                             "the server could not be reached",
	"tam yol olmalı":                                   "must be a full path",
	"uyarı":                                            "warning",
	"veri klasörü":                                     "data folder",
	"yalnızca kaydet, servis kurma":                    "enrol only, do not install the service",
	"yönetici olarak çalıştırın":                       "run this as an administrator",
	"çıkış kodu %d":                                    "exit code %d",
	"İzin ver":                                         "Allow",
	"İzin veriyor musunuz?":                            "Do you allow this?",
	"İçerik indirilemedi":                              "The content could not be downloaded",
}
