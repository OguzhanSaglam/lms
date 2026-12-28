package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type mac struct{}

func Native() Platform { return mac{} }
func startup()         {}

func protect(b []byte) ([]byte, error)   { return b, nil } // dosya izni 0600 ile korunur
func unprotect(b []byte) ([]byte, error) { return b, nil }

// SecureDir, veri klasörünü yalnızca root'a açar.
func SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func o(name string, args ...string) string { return out(context.Background(), name, args...) }

func (mac) OSVersion() string { return o("sw_vers", "-productVersion") }
func (mac) Serial() string {
	for _, l := range strings.Split(o("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"), "\n") {
		if strings.Contains(l, "IOPlatformSerialNumber") {
			if f := strings.Split(l, `"`); len(f) > 3 {
				return f[3]
			}
		}
	}
	return ""
}

func (m mac) Facts() (hw, osi, nw map[string]any) {
	mem, _ := unix.SysctlUint64("hw.memsize")
	model, _ := unix.Sysctl("hw.model")
	cpu, _ := unix.Sysctl("machdep.cpu.brand_string")
	var fs syscall.Statfs_t
	_ = syscall.Statfs("/", &fs)
	host, _ := os.Hostname()
	return map[string]any{"manufacturer": "Apple", "model": model, "cpu_model": cpu, "memory_bytes": mem, "disk_total_bytes": fs.Blocks * uint64(fs.Bsize), "disk_free_bytes": fs.Bavail * uint64(fs.Bsize)},
		map[string]any{"version": m.OSVersion(), "hostname": host, "build": o("sw_vers", "-buildVersion")}, netFacts()
}

func (mac) Users() []User {
	if u := o("stat", "-f", "%Su", "/dev/console"); u != "" && u != "root" && u != "loginwindow" && u != "_mbsetupuser" {
		return []User{{u, true}}
	}
	return []User{}
}

// Software, /Applications altındaki uygulamaları ve Apple dışı kurulum paketlerini (pkg) listeler.
func (mac) Software(ctx context.Context) ([]Software, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	b, err := exec.CommandContext(c, "system_profiler", "-json", "SPApplicationsDataType").Output()
	if err != nil {
		return nil, err
	}
	var d struct {
		Apps []struct {
			Name    string   `json:"_name"`
			Version string   `json:"version"`
			From    string   `json:"obtained_from"`
			Signed  []string `json:"signed_by"`
			Path    string   `json:"path"`
		} `json:"SPApplicationsDataType"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	res := []Software{}
	for _, a := range d.Apps {
		if !strings.HasPrefix(a.Path, "/Applications/") {
			continue
		}
		pub := a.From
		if len(a.Signed) > 0 { // "Developer ID Application: Zoom Video Communications, Inc. (BJ4HAAB9B3)"
			if _, v, ok := strings.Cut(a.Signed[0], ": "); ok {
				pub = v
				if i := strings.LastIndex(v, " ("); i > 0 {
					pub = v[:i]
				}
			}
		}
		res = append(res, Software{Name: a.Name, Version: a.Version, Publisher: pub, Source: "app"})
	}
	for _, id := range strings.Fields(out(c, "pkgutil", "--pkgs")) {
		if strings.HasPrefix(id, "com.apple.") {
			continue
		}
		ver, date := "", ""
		for _, l := range strings.Split(out(c, "pkgutil", "--pkg-info", id), "\n") {
			if v, ok := strings.CutPrefix(l, "version: "); ok {
				ver = v
			} else if v, ok := strings.CutPrefix(l, "install-time: "); ok {
				if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
					date = time.Unix(n, 0).Format("2006-01-02")
				}
			}
		}
		res = append(res, Software{Name: id, Version: ver, InstallDate: date, Source: "pkg"})
	}
	return res, nil
}

func (mac) Hotfixes(context.Context) (map[string]bool, bool, error) { return nil, false, nil }

func (mac) InstallPackage(ctx context.Context, typ, file, args string) Result {
	switch typ {
	case "pkg":
		file, err := withExt(file, ".pkg")
		if err != nil {
			return Result{Exit: -1, Err: err}
		}
		defer os.Remove(file)
		// İçeriğin doğruluğu SHA-256 ile zaten kanıtlı. İmzasız kurum içi paket kurulabilir, bozuk ya da
		// güvenilmeyen imzalı paket kurulmaz.
		sig := run(ctx, time.Minute, "", "pkgutil", "--check-signature", file)
		if sig.Err != nil && !strings.Contains(sig.Log, "no signature") {
			return Result{Exit: sig.Exit, Log: sig.Log, Err: errors.New("Paket imzası doğrulanamadı")}
		}
		r := run(ctx, 2*time.Hour, "", "installer", "-verboseR", "-pkg", file, "-target", "/")
		r.Reboot = r.Err == nil && strings.Contains(strings.ToLower(r.Log), "restart is required")
		return r
	case "script":
		if err := os.Chmod(file, 0o700); err != nil {
			return Result{Err: err}
		}
		return run(ctx, time.Hour, "", file, split(args)...)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

// UninstallPackage: macOS'ta pkg kaldırma aracı yoktur. Paketin kurduğu dosyalar kayıtlarından (receipt)
// bulunup silinir; kimlik kaldırma parametresinden, yoksa yazılım adıyla eşleşen kayıttan alınır.
func (m mac) UninstallPackage(ctx context.Context, typ, name, file, args string) Result {
	if typ == "script" {
		return m.InstallPackage(ctx, typ, file, args)
	}
	if typ != "pkg" {
		return Result{Exit: -1, Err: errUnsupported}
	}
	id := strings.TrimSpace(args)
	if id == "" {
		var hit []string
		for _, x := range strings.Fields(out(ctx, "pkgutil", "--pkgs")) {
			if strings.EqualFold(x, name) || strings.EqualFold(x[strings.LastIndexByte(x, '.')+1:], strings.ReplaceAll(name, " ", "")) {
				hit = append(hit, x)
			}
		}
		if len(hit) != 1 {
			return Result{Exit: -1, Err: errors.New("Hangi paketin kaldırılacağı belirsiz; kaldırma parametresine paket kimliğini (ör. com.firma.uygulama) yazın")}
		}
		id = hit[0]
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(id) || strings.HasPrefix(id, "com.apple.") {
		return Result{Exit: -1, Err: errors.New("Paket kimliği geçersiz")}
	}
	info := run(ctx, time.Minute, "", "pkgutil", "--pkg-info", id)
	if info.Err != nil {
		return Result{Log: tr("Zaten kurulu değil.")}
	}
	root := "/"
	for _, l := range strings.Split(info.Log, "\n") {
		if v, ok := strings.CutPrefix(l, "location: "); ok {
			root = filepath.Join("/", strings.TrimSpace(v))
		}
	}
	files := strings.Split(out(ctx, "pkgutil", "--only-files", "--files", id), "\n")
	dirs := strings.Split(out(ctx, "pkgutil", "--only-dirs", "--files", id), "\n")
	n, bad := 0, 0
	for _, f := range files {
		p := filepath.Join(root, f)
		if f == "" || strings.HasPrefix(p, "/System/") {
			continue
		}
		if err := os.Remove(p); err == nil {
			n++
		} else if !os.IsNotExist(err) {
			bad++
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- { // alt klasörler sonda listelenir; yalnızca boş kalanlar silinir
		if dirs[i] != "" {
			_ = syscall.Rmdir(filepath.Join(root, dirs[i]))
		}
	}
	res := Result{Log: tr("%d dosya silindi.", n)}
	if bad > 0 {
		res.Err = errors.New("Bazı dosyalar silinemedi")
		return res
	}
	if r := run(ctx, time.Minute, "", "pkgutil", "--forget", id); r.Err != nil {
		res.Err = r.Err
	}
	return res
}

func (m mac) InstallPatch(ctx context.Context, _ string, d Detection, opt map[string]string, file string) Result {
	if d.Type == "app" && file != "" {
		return m.InstallPackage(ctx, "pkg", file, "")
	}
	label, restart, name := "", false, d.Name
	if name == "" {
		name = "macOS"
	}
	l := strings.Split(run(ctx, 10*time.Minute, "", "softwareupdate", "--list").Log, "\n")
	for i, x := range l {
		if v, ok := strings.CutPrefix(strings.TrimSpace(x), "* Label: "); ok && i+1 < len(l) && strings.HasPrefix(strings.TrimSpace(l[i+1]), "Title: "+name) && strings.Contains(l[i+1], "Version: "+d.FixedVersion+",") { // Safari ile macOS aynı sürüm numarasını taşıyabilir
			label, restart = v, strings.Contains(l[i+1], "Action: restart")
		}
	}
	if label == "" {
		return Result{Exit: 4, Err: errors.New("Apple bu güncellemeyi bu cihaza sunmuyor")}
	}
	if restart && runtime.GOARCH == "arm64" { // Apple Silicon'da sistem sürümünü yalnızca parola giren kullanıcı ya da MDM yükseltebilir
		m.NotifyUser(tr("macOS güncellemesi gerekli"), tr("Sistem Ayarları > Genel > Yazılım Güncelleme bölümünden macOS %s sürümünü kurun.", d.FixedVersion))
		return Result{Exit: 5, Err: errors.New("Apple Silicon bilgisayarda macOS sürümünü kullanıcı ya da MDM yükseltebilir; kullanıcıya bildirim gösterildi")}
	}
	r := run(ctx, 3*time.Hour, "", "softwareupdate", "--install", label, "--agree-to-license")
	r.Reboot = r.Err == nil && restart
	return r
}

func (mac) UninstallPatch(context.Context, string, Detection) Result {
	return Result{Exit: -1, Err: errors.New("macOS güncellemesi geri alınamaz")}
}

func (mac) Reboot(min int, msg string) error {
	c := exec.Command("shutdown", "-r", "+"+strconv.Itoa(min), msg) // arka plana geçer; çıktısı beklenmez
	return c.Run()
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "").Replace(s) + `"`
}

func asConsole(ctx context.Context, args ...string) (*exec.Cmd, string, error) {
	u := (mac{}).Users()
	if len(u) == 0 {
		return nil, "", errNoDesktop
	}
	uid := o("id", "-u", u[0].Username)
	return exec.CommandContext(ctx, "launchctl", append([]string{"asuser", uid, "sudo", "-u", u[0].Username}, args...)...), u[0].Username, nil
}

func (mac) NotifyUser(title, msg string) {
	if c, _, err := asConsole(context.Background(), "osascript", "-e", "display notification "+quote(msg)+" with title "+quote(title)); err == nil {
		_ = c.Run()
	}
}

func (mac) Consent(ctx context.Context, admin, reason string, rec bool) (bool, string) {
	msg := tr("%s bilgisayarınıza bağlanmak istiyor.", admin)
	if reason != "" {
		msg += "\n" + tr("Neden: %s", reason)
	}
	if rec {
		msg += "\n" + tr("Oturum kaydedilecek.")
	}
	yes, no := tr("İzin ver"), tr("Reddet")
	c, u, err := asConsole(ctx, "osascript", "-e", "display dialog "+quote(msg)+" buttons {"+quote(no)+", "+quote(yes)+"} default button "+quote(no)+" with title "+quote(tr("Uzaktan destek"))+" giving up after 110")
	if err != nil {
		return false, ""
	}
	b, err := c.Output()
	return err == nil && strings.HasPrefix(string(b), "button returned:"+yes), u
}

func (mac) Capture(ctx context.Context) (*capture, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c, _, err := asConsole(ctx, self, "capture-helper", langName())
	if err != nil {
		return nil, err
	}
	return startCapture(c)
}

const pfBefore = "/Library/Application Support/LMS/pf-before"

// Isolate, macOS'un paket süzgeciyle (pf) yönetim sunucusu dışındaki bütün trafiği keser.
// pf kuralları yeniden başlatınca silinir; agent açılışta yeniden uygular (bkz. Agent.reisolate).
func (mac) Isolate(ctx context.Context, on bool, hosts []string) error {
	pf := func(in string, a ...string) error { return run(ctx, time.Minute, in, "pfctl", a...).Err }
	if !on {
		b, err := os.ReadFile(pfBefore)
		if err != nil {
			return nil
		}
		if pf("", "-f", "/etc/pf.conf") != nil {
			return errors.New("Güvenlik duvarı eski hâline döndürülemedi")
		}
		if string(b) != "on" {
			_ = pf("", "-d")
		}
		return os.Remove(pfBefore)
	}
	if len(hosts) == 0 {
		return errors.New("Yönetim sunucusunun adresi çözülemedi; cihaz erişilemez kalmasın diye yalıtılmadı")
	}
	if _, err := os.Stat(pfBefore); err != nil {
		st := "off"
		if strings.Contains(o("pfctl", "-s", "info"), "Status: Enabled") {
			st = "on"
		}
		_ = os.MkdirAll(filepath.Dir(pfBefore), 0o700)
		if err := os.WriteFile(pfBefore, []byte(st), 0o600); err != nil {
			return err
		}
	}
	r := "set skip on lo0\nblock drop all\npass out quick proto udp to any port { 53 67 547 } keep state\npass quick inet6 proto icmp6 all\n"
	for _, h := range hosts {
		ip, port, _ := net.SplitHostPort(h)
		r += fmt.Sprintf("pass out quick proto tcp to %s port %s keep state\n", ip, port)
	}
	if pf(r, "-f", "-") != nil {
		_ = (mac{}).Isolate(ctx, false, nil)
		return errors.New("Ağ yalıtılamadı")
	}
	_ = pf("", "-e") // zaten açıksa hata verir
	if !strings.Contains(o("pfctl", "-s", "info"), "Status: Enabled") {
		_ = (mac{}).Isolate(ctx, false, nil)
		return errors.New("Ağ yalıtılamadı")
	}
	_ = pf("", "-F", "states") // açık bağlantılar da kesilir
	return nil
}

func (mac) Kill(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }

var macUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// SetPassword, parolayı dscl'ye standart girdiden verir; süreç listesinde görünmez.
func (mac) SetPassword(ctx context.Context, u, pw string) error {
	if !macUser.MatchString(u) || strings.ContainsAny(pw, " \t\r\n\"'\\") || pw == "" {
		return errors.New("Kullanıcı adı ya da parola geçersiz")
	}
	path := "/Users/" + u
	if run(ctx, time.Minute, "", "dscl", ".", "-read", path, "UniqueID").Err != nil {
		return errors.New("Bu kullanıcı cihazda yok")
	}
	r := run(ctx, time.Minute, "passwd "+path+" "+pw+"\nauth "+u+" "+pw+"\n", "dscl", ".")
	if r.Err == nil && !strings.Contains(r.Log, "Error") && !strings.Contains(r.Log, "passwd: ") && !strings.Contains(r.Log, "not permitted") && !strings.Contains(r.Log, "failed") {
		return nil
	}
	if strings.Contains(run(ctx, time.Minute, "", "sysadminctl", "-secureTokenStatus", u).Log, "is ENABLED") {
		return errors.New("Hesabın Secure Token'ı var; macOS eski parola olmadan değiştirmez. Bu iş için hiç oturum açılmamış ayrı bir yönetici hesabı kullanın")
	}
	return errors.New("Parola değiştirilemedi")
}

func boolv(m map[string]any, k string) bool   { v, _ := m[k].(bool); return v }
func numv(m map[string]any, k string) float64 { v, _ := m[k].(float64); return v }

func (mac) Enforce(ctx context.Context, m map[string]any) (bad []string) {
	const fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	if boolv(m, "firewall") {
		_ = run(ctx, time.Minute, "", fw, "--setglobalstate", "on")
		if !strings.Contains(out(ctx, fw, "--getglobalstate"), "enabled") {
			bad = append(bad, "Güvenlik duvarı açılamadı")
		}
	}
	if boolv(m, "disk_encryption") && !strings.Contains(o("fdesetup", "status"), "FileVault is On") {
		bad = append(bad, "Disk şifrelemesi (FileVault) kapalı")
	}
	if n := int(numv(m, "password_min_length")); n > 0 {
		want := "minChars=" + strconv.Itoa(n)
		if !strings.Contains(out(ctx, "pwpolicy", "-getglobalpolicy"), want) && run(ctx, time.Minute, "", "pwpolicy", "-setglobalpolicy", want).Err != nil {
			bad = append(bad, "Parola uzunluğu ayarlanamadı")
		}
	}
	if n := int(numv(m, "screen_lock_minutes")); n > 0 && !macScreenLock(ctx, n*60) {
		bad = append(bad, "Ekran kilidi ayarlanamadı")
	}
	return
}

// macScreenLock, giriş ekranı ve oturumdaki kullanıcı için boşta kalma süresini ayarlar. Uyanınca parola
// istenmesini macOS yalnızca kullanıcının kendisine ya da MDM'e değiştirtir; kapalıysa uygunsuz sayılır.
func macScreenLock(ctx context.Context, sec int) bool {
	v := strconv.Itoa(sec)
	if run(ctx, time.Minute, "", "defaults", "write", "/Library/Preferences/com.apple.screensaver", "loginWindowIdleTime", "-int", v).Err != nil {
		return false
	}
	c, _, err := asConsole(ctx, "defaults", "-currentHost", "write", "com.apple.screensaver", "idleTime", "-int", v)
	if err != nil {
		return true // oturum açan yok
	}
	if c.Run() != nil {
		return false
	}
	c, _, err = asConsole(ctx, "sysadminctl", "-screenLock", "status")
	if err != nil {
		return true
	}
	b, _ := c.CombinedOutput()
	return !strings.Contains(string(b), "screenLock is off")
}

// macVolumes: en son denetlenen bağlı birimler. diskutil pahalıdır, yalnızca liste değişince çalıştırılır.
var macVolumes string

// macUSBProtocol sınamada disk görüntüsüyle değiştirilir.
var macUSBProtocol = "USB"

// BlockUSB, USB depolama birimlerini takılır takılmaz çıkarır. macOS çekirdek uzantısız sürücü kapatmaya izin vermez.
func (mac) BlockUSB(ctx context.Context, block bool) ([]string, error) {
	if !block {
		macVolumes = ""
		return nil, nil
	}
	es, err := os.ReadDir("/Volumes")
	if err != nil {
		return nil, err
	}
	var names, cut []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	if now := strings.Join(names, "\x00"); now == macVolumes {
		return nil, nil
	}
	for _, n := range names {
		p := "/Volumes/" + n
		var a, b syscall.Stat_t
		if syscall.Stat(p, &a) != nil || syscall.Stat("/", &b) != nil || a.Dev == b.Dev {
			continue
		}
		info := out(ctx, "diskutil", "info", p)
		if field(info, "Protocol") != macUSBProtocol {
			continue
		}
		disk := field(info, "Part of Whole")
		if disk == "" || run(ctx, time.Minute, "", "diskutil", "unmountDisk", "force", disk).Err != nil {
			err = errors.New("USB birimi çıkarılamadı: " + n)
			continue
		}
		_ = run(ctx, time.Minute, "", "diskutil", "eject", disk)
		cut = append(cut, strings.TrimSpace(field(info, "Device / Media Name")+" ("+n+")"))
	}
	if err == nil {
		if es, e := os.ReadDir("/Volumes"); e == nil {
			names = names[:0]
			for _, x := range es {
				names = append(names, x.Name())
			}
			macVolumes = strings.Join(names, "\x00")
		}
	}
	return cut, err
}

// field, "Ad:  değer" satırından değeri alır.
func field(s, key string) string {
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (mac) Processes() ([]Proc, error) {
	b, err := exec.Command("ps", "-axo", "pid=,ppid=,user=,comm=").Output()
	if err != nil {
		return nil, err
	}
	names, ppid, res := map[int]string{}, map[int]int{}, []Proc{}
	for _, l := range strings.Split(string(b), "\n") {
		var f [3]string
		rest := l
		for i := range f { // yol boşluk içerebilir: yalnızca ilk üç sütun ayrılır
			rest = strings.TrimLeft(rest, " ")
			f[i], rest, _ = strings.Cut(rest, " ")
		}
		rest = strings.TrimSpace(rest)
		pid, err := strconv.Atoi(f[0])
		if err != nil || rest == "" {
			continue
		}
		ppid[pid], _ = strconv.Atoi(f[1])
		names[pid] = rest[strings.LastIndexByte(rest, '/')+1:]
		res = append(res, Proc{PID: pid, Name: names[pid], User: f[2]})
	}
	for i := range res {
		res[i].Parent = names[ppid[res[i].PID]]
	}
	return res, nil
}

func (mac) CommandLine(pid int) string { return o("ps", "-o", "command=", "-p", strconv.Itoa(pid)) }

func (m mac) Health(ctx context.Context) map[string]any {
	l := strings.Fields(strings.Trim(o("sysctl", "-n", "vm.loadavg"), "{} "))
	h := map[string]any{}
	if len(l) > 1 {
		v, _ := strconv.ParseFloat(strings.Replace(l[1], ",", ".", 1), 64)
		h["cpu_percent"] = min(100, 100*v/float64(runtime.NumCPU()))
	}
	total, _ := unix.SysctlUint64("hw.memsize")
	if vm := out(ctx, "vm_stat"); total > 0 && vm != "" {
		page := uint64(os.Getpagesize())
		used := uint64(0)
		for _, k := range []string{"Pages active", "Pages wired down", "Pages occupied by compressor"} {
			n, _ := strconv.ParseUint(strings.TrimSuffix(field(vm, k), "."), 10, 64)
			used += n * page
		}
		h["memory_percent"] = min(100, 100*float64(used)/float64(total))
	}
	dirs := []string{"/Library/Logs/DiagnosticReports"}
	for _, u := range m.Users() {
		dirs = append(dirs, "/Users/"+u.Username+"/Library/Logs/DiagnosticReports")
	}
	crash, hang := 0, 0
	for _, d := range dirs {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			i, err := e.Info()
			if err != nil || time.Since(i.ModTime()) > time.Hour {
				continue
			}
			switch filepath.Ext(e.Name()) {
			case ".ips", ".crash":
				crash++
			case ".hang", ".spin":
				hang++
			}
		}
	}
	h["crash_count"], h["hang_count"] = crash, hang
	return h
}
