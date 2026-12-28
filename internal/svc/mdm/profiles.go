package mdm

import (
	"encoding/json"
	"net/mail"
	"strconv"
	"strings"

	p "github.com/kurum/lms/internal/platform"
)

// Profil içerikleri platformdan bağımsız tutulur; Apple yapılandırma profiline ve Android politikasına burada çevrilir.

type wifi struct {
	SSID     string `json:"ssid"`
	Password string `json:"password"`
	Security string `json:"security"` // wpa (varsayılan) | wpa3 | open
	Hidden   bool   `json:"hidden"`
}

type vpn struct {
	Server   string `json:"server"`
	RemoteID string `json:"remote_id"`
	LocalID  string `json:"local_id"`
	Secret   string `json:"shared_secret"`
	AlwaysOn bool   `json:"always_on"`       // Android: VPN kopunca trafik kesilir
	Package  string `json:"android_package"` // Android'de VPN'i kuran uygulama
}

type email struct {
	Host    string `json:"host"` // Exchange ActiveSync sunucusu
	Address string `json:"address"`
	User    string `json:"username"`
	Domain  string `json:"domain"`
}

type restrictions struct {
	Passcode   int  `json:"passcode_min_length"`
	MaxFailed  int  `json:"max_failed_attempts"` // aşılırsa cihaz silinir
	AutoLock   int  `json:"auto_lock_minutes"`
	NoCamera   bool `json:"block_camera"`
	NoScreen   bool `json:"block_screenshots"`
	NoUSB      bool `json:"block_usb_data"`
	NoBackup   bool `json:"block_cloud_backup"`
	NoAppStore bool `json:"block_app_install"`
}

func parse[T any](b []byte) (T, error) {
	var v T
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, p.Invalid("payload", "ayarlar okunamadı: "+strings.TrimPrefix(err.Error(), "json: "))
	}
	return v, nil
}

// checkProfile, profili kaydetmeden önce doğrular; hatalı ayar cihaza gidince değil burada görülür.
func checkProfile(typ string, b []byte) error {
	req := func(ok bool, f string) error {
		if !ok {
			return p.Invalid("payload."+f, "zorunlu")
		}
		return nil
	}
	switch typ {
	case "wifi":
		x, err := parse[wifi](b)
		if err != nil {
			return err
		}
		if x.Security != "" && x.Security != "wpa" && x.Security != "wpa3" && x.Security != "open" {
			return p.Invalid("payload.security", "wpa, wpa3 ya da open olmalı")
		}
		return req(x.SSID != "" && len(x.SSID) <= 32, "ssid")
	case "vpn":
		x, err := parse[vpn](b)
		if err != nil {
			return err
		}
		return req(x.Server != "" || x.Package != "", "server")
	case "email":
		x, err := parse[email](b)
		if err != nil {
			return err
		}
		if x.Address != "" {
			if _, err := mail.ParseAddress(x.Address); err != nil {
				return p.Invalid("payload.address", "geçerli bir e-posta olmalı")
			}
		}
		return req(x.Host != "", "host")
	case "restrictions":
		x, err := parse[restrictions](b)
		if err != nil {
			return err
		}
		if x.Passcode < 0 || x.Passcode > 16 || x.MaxFailed < 0 || (x.MaxFailed > 0 && (x.MaxFailed < 2 || x.MaxFailed > 11)) || x.AutoLock < 0 || x.AutoLock > 60 {
			return p.Invalid("payload", "parola uzunluğu 0-16, hatalı deneme 2-11, otomatik kilit 0-60 dakika olabilir")
		}
		return nil
	}
	return p.Invalid("type", "wifi, vpn, email ya da restrictions olmalı")
}

type dict = map[string]any

const org = "LMS"

func payload(typ, id, uuid, name string, body dict) dict {
	d := dict{"PayloadType": typ, "PayloadVersion": 1, "PayloadIdentifier": id, "PayloadUUID": uuid, "PayloadDisplayName": name, "PayloadOrganization": org}
	for k, v := range body {
		d[k] = v
	}
	return d
}

func profileID(id string) string { return "local.kurum.lms.profile." + id }

// appleProfile, LMS profilini Apple yapılandırma profiline çevirir. user, e-posta profilinin adresi boşsa kullanılır.
func appleProfile(id, name, typ string, b []byte, user string) (dict, error) {
	uid := strings.ToUpper(id)
	base := profileID(id)
	var in []any
	add := func(t, suffix string, body dict) {
		in = append(in, payload(t, base+"."+suffix, strings.ToUpper(p.NewID()), name, body))
	}
	switch typ {
	case "wifi":
		x, err := parse[wifi](b)
		if err != nil {
			return nil, err
		}
		d := dict{"SSID_STR": x.SSID, "HIDDEN_NETWORK": x.Hidden, "AutoJoin": true, "EncryptionType": map[string]string{"": "WPA2", "wpa": "WPA2", "wpa3": "WPA3", "open": "None"}[x.Security]}
		if x.Password != "" {
			d["Password"] = x.Password
		} else if x.Security == "" {
			d["EncryptionType"] = "Any"
		}
		add("com.apple.wifi.managed", "wifi", d)
	case "vpn":
		x, err := parse[vpn](b)
		if err != nil {
			return nil, err
		}
		if x.Server == "" {
			return nil, p.Conflict("Bu VPN profili yalnızca Android içindir")
		}
		rid := x.RemoteID
		if rid == "" {
			rid = x.Server
		}
		add("com.apple.vpn.managed", "vpn", dict{"UserDefinedName": name, "VPNType": "IKEv2", "IKEv2": dict{"RemoteAddress": x.Server, "RemoteIdentifier": rid, "LocalIdentifier": x.LocalID, "AuthenticationMethod": "SharedSecret", "SharedSecret": x.Secret, "ExtendedAuthEnabled": 0}})
	case "email":
		x, err := parse[email](b)
		if err != nil {
			return nil, err
		}
		if x.Address == "" {
			x.Address = user
		}
		d := dict{"Host": x.Host, "SSL": true, "EmailAddress": x.Address}
		if x.User != "" {
			d["UserName"] = x.User
		} else {
			d["UserName"] = x.Address
		}
		if x.Domain != "" {
			d["UserName"] = x.Domain + `\` + d["UserName"].(string)
		}
		add("com.apple.eas.account", "eas", d)
	case "restrictions":
		x, err := parse[restrictions](b)
		if err != nil {
			return nil, err
		}
		if x.Passcode > 0 || x.MaxFailed > 0 || x.AutoLock > 0 {
			d := dict{"forcePIN": true, "allowSimple": false}
			if x.Passcode > 0 {
				d["minLength"] = x.Passcode
			}
			if x.MaxFailed > 0 {
				d["maxFailedAttempts"] = x.MaxFailed
			}
			if x.AutoLock > 0 {
				d["maxInactivity"] = min(x.AutoLock, 15) // iOS en çok 15 dakikaya izin verir
			}
			add("com.apple.mobiledevice.passwordpolicy", "passcode", d)
		}
		add("com.apple.applicationaccess", "restrictions", dict{"allowCamera": !x.NoCamera, "allowScreenShot": !x.NoScreen, "allowUSBRestrictedMode": true, "allowCloudBackup": !x.NoBackup, "allowAppInstallation": !x.NoAppStore})
	}
	return payload("Configuration", base, uid, name, dict{"PayloadContent": in, "PayloadScope": "System", "PayloadRemovalDisallowed": true}), nil
}

type assigned struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Store   string          `json:"store_id"`
	Payload json.RawMessage `json:"-"`
}

// androidPolicy, cihaza atanmış bütün profil ve uygulamalardan tek bir Android Management politikası üretir.
func androidPolicy(items []assigned, user string, owned bool) (dict, error) {
	d := dict{
		"statusReportingSettings":   dict{"deviceSettingsEnabled": true, "softwareInfoEnabled": true, "hardwareStatusEnabled": true, "networkInfoEnabled": true, "applicationReportsEnabled": false},
		"advancedSecurityOverrides": dict{"googlePlayProtectVerifyApps": "VERIFY_APPS_ENFORCED"},
		"encryptionPolicy":          "ENABLED_WITHOUT_PASSWORD",
		"playStoreMode":             "BLACKLIST", // yazılmazsa listede olmayan bütün uygulamalar silinir
	}
	var apps, nets []any
	for _, x := range items {
		if x.Kind == "app" {
			apps = append(apps, dict{"packageName": x.Store, "installType": "FORCE_INSTALLED"})
			continue
		}
		switch x.Type {
		case "wifi":
			w, err := parse[wifi](x.Payload)
			if err != nil {
				return nil, err
			}
			c := dict{"SSID": w.SSID, "AutoConnect": true, "HiddenSSID": w.Hidden, "Security": map[string]string{"": "WPA-PSK", "wpa": "WPA-PSK", "wpa3": "WPA3-Personal", "open": "None"}[w.Security]}
			if w.Password != "" {
				c["Passphrase"] = w.Password
			} else {
				c["Security"] = "None"
			}
			nets = append(nets, dict{"GUID": x.ID, "Name": x.Name, "Type": "WiFi", "WiFi": c})
		case "vpn":
			v, err := parse[vpn](x.Payload)
			if err != nil {
				return nil, err
			}
			if v.Package != "" {
				apps = append(apps, dict{"packageName": v.Package, "installType": "FORCE_INSTALLED"})
				d["alwaysOnVpnPackage"] = dict{"packageName": v.Package, "lockdownEnabled": v.AlwaysOn}
			}
		case "email":
			e, err := parse[email](x.Payload)
			if err != nil {
				return nil, err
			}
			if e.Address == "" {
				e.Address = user
			}
			if e.User == "" {
				e.User = e.Address
			}
			if e.Domain != "" {
				e.User = e.Domain + `\` + e.User
			}
			apps = append(apps, dict{"packageName": "com.google.android.gm", "installType": "FORCE_INSTALLED", "managedConfiguration": dict{"email_address": e.Address, "exchange_host": e.Host, "exchange_username": e.User, "exchange_ssl_required": true}})
		case "restrictions":
			r, err := parse[restrictions](x.Payload)
			if err != nil {
				return nil, err
			}
			if r.Passcode > 0 || r.MaxFailed > 0 {
				q := dict{"passwordScope": "SCOPE_DEVICE", "passwordQuality": "NUMERIC_COMPLEX", "passwordMinimumLength": max(r.Passcode, 4)}
				if !owned {
					q["passwordScope"] = "SCOPE_PROFILE"
				}
				if r.MaxFailed > 0 {
					q["maximumFailedPasswordsForWipe"] = r.MaxFailed
				}
				d["passwordPolicies"] = []any{q}
			}
			if r.AutoLock > 0 {
				d["maximumTimeToLock"] = strconv.Itoa(r.AutoLock * 60000) // int64 alanları JSON'da metindir
			}
			if r.NoCamera {
				d["cameraAccess"] = "CAMERA_ACCESS_DISABLED"
			}
			if r.NoScreen {
				d["screenCaptureDisabled"] = true
			}
			if r.NoUSB {
				d["deviceConnectivityManagement"] = dict{"usbDataAccess": "DISALLOW_USB_DATA_TRANSFER"}
			}
			if r.NoAppStore {
				d["playStoreMode"] = "WHITELIST"
			}
		}
	}
	if apps != nil {
		d["applications"] = apps
	}
	if nets != nil {
		d["openNetworkConfiguration"] = dict{"Type": "UnencryptedConfiguration", "NetworkConfigurations": nets}
	}
	return d, nil
}
