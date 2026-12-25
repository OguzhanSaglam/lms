package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type mac struct{}

func Native() Platform { return mac{} }

func protect(b []byte) ([]byte, error)   { return b, nil }
func unprotect(b []byte) ([]byte, error) { return b, nil }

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
	mem, _ := strconv.ParseUint(o("sysctl", "-n", "hw.memsize"), 10, 64)
	var fs syscall.Statfs_t
	_ = syscall.Statfs("/", &fs)
	host, _ := os.Hostname()
	var ips []string
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			ips = append(ips, n.IP.String())
		}
	}
	return map[string]any{"manufacturer": "Apple", "model": o("sysctl", "-n", "hw.model"), "cpu_model": o("sysctl", "-n", "machdep.cpu.brand_string"), "memory_bytes": mem, "disk_total_bytes": fs.Blocks * uint64(fs.Bsize), "disk_free_bytes": fs.Bavail * uint64(fs.Bsize)},
		map[string]any{"version": m.OSVersion(), "hostname": host}, map[string]any{"addresses": ips}
}

func (mac) Users() []User {
	if u := o("stat", "-f", "%Su", "/dev/console"); u != "" && u != "root" {
		return []User{{u, true}}
	}
	return []User{}
}

func (mac) Software(ctx context.Context) ([]Software, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	b, err := exec.CommandContext(c, "system_profiler", "-json", "SPApplicationsDataType").Output()
	if err != nil {
		return nil, err
	}
	var d struct {
		Apps []struct {
			Name    string `json:"_name"`
			Version string `json:"version"`
			From    string `json:"obtained_from"`
			Path    string `json:"path"`
		} `json:"SPApplicationsDataType"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	res := []Software{}
	for _, a := range d.Apps {
		if strings.HasPrefix(a.Path, "/Applications/") {
			res = append(res, Software{Name: a.Name, Version: a.Version, Publisher: a.From, Source: "app"})
		}
	}
	return res, nil
}

func (mac) Hotfixes(context.Context) (map[string]bool, bool, error) { return nil, false, nil }

func (mac) InstallPackage(ctx context.Context, typ, file, args string) Result {
	switch typ {
	case "pkg":
		if r := run(ctx, time.Minute, "", "pkgutil", "--check-signature", file); r.Err != nil {
			return Result{Exit: r.Exit, Log: r.Log, Err: errors.New("Paket imzası doğrulanamadı")}
		}
		return run(ctx, 2*time.Hour, "", "installer", "-pkg", file, "-target", "/")
	case "script":
		if err := os.Chmod(file, 0o700); err != nil {
			return Result{Err: err}
		}
		return run(ctx, time.Hour, "", file, split(args)...)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (m mac) UninstallPackage(ctx context.Context, typ, _, file, args string) Result {
	if typ == "script" {
		return m.InstallPackage(ctx, typ, file, args)
	}
	return Result{Exit: -1, Err: errors.New("PKG paketleri için kaldırma betiği dağıtın")}
}

func (m mac) InstallPatch(ctx context.Context, _ string, d Detection, _ map[string]string, file string) Result {
	if d.Type == "app" && file != "" {
		return m.InstallPackage(ctx, "pkg", file, "")
	}
	label := ""
	for _, l := range strings.Split(run(ctx, 10*time.Minute, "", "softwareupdate", "--list").Log, "\n") {
		if x, ok := strings.CutPrefix(strings.TrimSpace(l), "* Label: "); ok && strings.Contains(x, d.FixedVersion) {
			label = x
		}
	}
	if label == "" {
		return Result{Exit: 4, Err: errors.New("Apple bu güncellemeyi bu cihaza sunmuyor")}
	}
	r := run(ctx, 3*time.Hour, "", "softwareupdate", "--install", label, "--agree-to-license")
	r.Reboot = r.Err == nil
	return r
}

func (mac) UninstallPatch(context.Context, string, Detection) Result {
	return Result{Exit: -1, Err: errors.New("macOS güncellemesi geri alınamaz")}
}
func (mac) Reboot(min int, msg string) error {
	return run(context.Background(), time.Minute, "", "shutdown", "-r", "+"+strconv.Itoa(min), msg).Err
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

func asConsole(ctx context.Context, args ...string) (*exec.Cmd, string, error) {
	u := (mac{}).Users()
	if len(u) == 0 {
		return nil, "", errors.New("açık bir masaüstü oturumu yok")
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
	msg := admin + " bilgisayarınıza bağlanmak istiyor. " + reason
	if rec {
		msg += " Oturum kaydedilecek."
	}
	c, u, err := asConsole(ctx, "osascript", "-e", "display dialog "+quote(msg)+` buttons {"Reddet", "İzin ver"} default button "Reddet" with title "Uzaktan destek" giving up after 110`)
	if err != nil {
		return false, ""
	}
	b, err := c.Output()
	return err == nil && strings.Contains(string(b), "İzin ver"), u
}

// Ekran yakalama ScreenCaptureKit (cgo + kullanıcı TCC izni) gerektirir; bu derlemede yoktur.
func (mac) CaptureCommand(context.Context) (*exec.Cmd, error) {
	return nil, errors.New("macOS ekran paylaşımı bu sürümde yok")
}

type screen struct{}

func newScreen() (*screen, error)             { return nil, errUnsupported }
func (*screen) capture() (*image.RGBA, error) { return nil, errUnsupported }
func (*screen) input(inputEvent)              {}

func (mac) Isolate(ctx context.Context, on bool, hosts []string) error {
	if !on {
		return run(ctx, time.Minute, "", "pfctl", "-f", "/etc/pf.conf").Err
	}
	if len(hosts) == 0 {
		return errors.New("Yönetim sunucusunun adresi çözülemedi; cihaz yalıtılmadı")
	}
	r := "set skip on lo0\nblock drop all\npass out proto udp to any port { 53 67 } keep state\n"
	for _, h := range hosts {
		ip, port, _ := net.SplitHostPort(h)
		r += fmt.Sprintf("pass out proto tcp to %s port %s keep state\n", ip, port)
	}
	x := run(ctx, time.Minute, r, "pfctl", "-E", "-f", "-")
	if x.Err != nil {
		return errors.New("Ağ yalıtılamadı")
	}
	return nil
}
func (mac) Kill(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }
func (mac) SetPassword(context.Context, string, string) error {
	return errors.New("macOS'ta yerel yönetici parolası değişimi bu sürümde yok (Secure Token gerektirir)")
}

func boolv(m map[string]any, k string) bool   { v, _ := m[k].(bool); return v }
func numv(m map[string]any, k string) float64 { v, _ := m[k].(float64); return v }

func (mac) Enforce(ctx context.Context, m map[string]any) (bad []string) {
	if boolv(m, "firewall") && run(ctx, time.Minute, "", "/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on").Err != nil {
		bad = append(bad, "Güvenlik duvarı açılamadı")
	}
	if boolv(m, "disk_encryption") && !strings.Contains(o("fdesetup", "status"), "FileVault is On") {
		bad = append(bad, "Disk şifrelemesi (FileVault) kapalı")
	}
	if n := int(numv(m, "password_min_length")); n > 0 && run(ctx, time.Minute, "", "pwpolicy", "-setglobalpolicy", "minChars="+strconv.Itoa(n)).Err != nil {
		bad = append(bad, "Parola uzunluğu ayarlanamadı")
	}
	if n := int(numv(m, "screen_lock_minutes")); n > 0 && run(ctx, time.Minute, "", "defaults", "write", "/Library/Preferences/com.apple.screensaver", "loginWindowIdleTime", "-int", strconv.Itoa(n*60)).Err != nil {
		bad = append(bad, "Ekran kilidi ayarlanamadı")
	}
	return
}
func (mac) BlockUSB(context.Context, bool) ([]string, error) { return nil, errUnsupported }
func (mac) Processes() ([]Proc, error) {
	names, res := map[int]string{}, []Proc{}
	type row struct{ pid, ppid int }
	var rs []row
	for _, l := range strings.Split(o("ps", "-axo", "pid=,ppid=,comm="), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		pp, _ := strconv.Atoi(f[1])
		c := f[2]
		names[pid] = c[strings.LastIndexByte(c, '/')+1:]
		rs = append(rs, row{pid, pp})
	}
	for _, r := range rs {
		res = append(res, Proc{PID: r.pid, Name: names[r.pid], Parent: names[r.ppid]})
	}
	return res, nil
}
func (mac) CommandLine(pid int) string { return o("ps", "-o", "command=", "-p", strconv.Itoa(pid)) }
func (mac) Health(context.Context) map[string]any {
	l := strings.Fields(strings.Trim(o("sysctl", "-n", "vm.loadavg"), "{} "))
	n, _ := strconv.ParseFloat(o("sysctl", "-n", "hw.ncpu"), 64)
	m := map[string]any{}
	if len(l) > 1 && n > 0 {
		v, _ := strconv.ParseFloat(l[1], 64)
		m["cpu_percent"] = min(100, 100*v/n)
	}
	return m
}
