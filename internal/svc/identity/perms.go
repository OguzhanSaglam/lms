package identity

// permissions, ince taneli yetki kodlarının tam listesidir.
var permissions = map[string]string{
	"*":                         "Tüm işlemler",
	"identity.read":             "Kullanıcı ve ayarları görme",
	"identity.manage":           "Kullanıcı, rol ve dizin yönetimi",
	"endpoint.device.read":      "Cihazları görme",
	"endpoint.device.manage":    "Cihaz yenileme ve emekliye ayırma",
	"endpoint.enroll":           "Kayıt kodu üretme",
	"endpoint.policy.read":      "Politikaları görme",
	"endpoint.policy.manage":    "Politika yayımlama ve atama",
	"endpoint.site.manage":      "Şube ve grup yönetimi",
	"patch.read":                "Yamaları görme",
	"patch.scan":                "Yama taraması başlatma",
	"patch.deploy":              "Yama dağıtımı",
	"software.read":             "Yazılım dağıtımlarını görme",
	"software.manage":           "Paket yükleme ve dağıtma",
	"itsm.read":                 "Tüm talepleri görme",
	"itsm.manage":               "Talep çözme ve atama",
	"itsm.configure":            "SLA, katalog ve otomasyon ayarları",
	"asset.read":                "Varlıkları görme",
	"asset.manage":              "Varlık ve lisans yönetimi",
	"monitoring.read":           "İzlemeyi görme",
	"monitoring.manage":         "İzleme ayarları ve alarm üstlenme",
	"siem.read":                 "Güvenlik olaylarını ve logları görme",
	"siem.manage":               "Olay ve kural yönetimi",
	"vulnerability.read":        "Zafiyetleri görme",
	"vulnerability.manage":      "Zafiyet tanımı ekleme",
	"edr.read":                  "Tehditleri görme",
	"edr.contain":               "Cihaz yalıtma ve süreç sonlandırma",
	"dlp.read":                  "Veri koruma olaylarını görme",
	"dlp.manage":                "Veri koruma kuralları",
	"mdm.read":                  "Mobil cihazları görme",
	"mdm.manage":                "Mobil cihaz yönetimi",
	"dex.read":                  "Çalışan deneyimi puanları",
	"dex.manage":                "Anket yönetimi",
	"pam.read":                  "Kasadaki hesapları (parola olmadan) görme",
	"pam.session.request":       "Ayrıcalıklı erişim isteme",
	"pam.session.approve":       "Ayrıcalıklı erişimi onaylama",
	"pam.manage":                "Kasa yönetimi",
	"remote.session.start":      "Uzak oturum başlatma",
	"remote.session.unattended": "Kullanıcı onayı olmadan uzak oturum (PAM onayı ile)",
	"remote.recording.read":     "Oturum kayıtlarını izleme",
	"report.read":               "Raporları görme",
	"report.manage":             "Rapor tanımlama",
	"audit.read":                "Denetim kaydını görme",
	"notification.manage":       "Bildirim kanalları",
}

type roleSeed struct {
	name, desc string
	perms      []string
}

var readAll = []string{"endpoint.device.read", "endpoint.policy.read", "patch.read", "software.read", "asset.read", "monitoring.read", "dex.read", "mdm.read", "vulnerability.read", "report.read"}

func with(base []string, more ...string) []string {
	return append(append([]string{}, base...), more...)
}

var roleSeeds = []roleSeed{
	{"admin", "Tüm işlemler", []string{"*"}},
	{"technician", "Cihaz, yama, yazılım ve destek işlemleri", with(readAll, "endpoint.device.manage", "endpoint.enroll", "patch.scan", "patch.deploy", "software.manage", "itsm.read", "itsm.manage", "monitoring.manage", "remote.session.start", "mdm.manage", "pam.read", "pam.session.request")},
	{"helpdesk", "Destek talepleri ve temel cihaz işlemleri", []string{"endpoint.device.read", "endpoint.device.manage", "itsm.read", "itsm.manage", "asset.read", "dex.read", "remote.session.start", "report.read"}},
	{"security", "Güvenlik olayları ve müdahale", with(readAll, "siem.read", "siem.manage", "edr.read", "edr.contain", "dlp.read", "dlp.manage", "vulnerability.manage", "itsm.read", "itsm.manage", "pam.read", "pam.session.request", "pam.session.approve", "audit.read", "remote.recording.read")},
	{"viewer", "Salt okunur", with(readAll, "itsm.read")},
	{"auditor", "Salt okunur ve denetim kaydı", with(readAll, "itsm.read", "siem.read", "edr.read", "dlp.read", "pam.read", "identity.read", "audit.read", "remote.recording.read")},
	{"user", "Yalnızca kendi destek talepleri", []string{}},
}
