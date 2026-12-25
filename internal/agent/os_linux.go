package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type linux struct{}

func Native() Platform { return linux{} }

func protect(b []byte) ([]byte, error)   { return b, nil } // dosya izni 0600 ile korunur
func unprotect(b []byte) ([]byte, error) { return b, nil }

func readTrim(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }

func osRelease() (name, ver, id string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux", "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		v = strings.Trim(v, `"`)
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			ver = v
		case "ID":
			id = v
		}
	}
	return
}

func (linux) OSVersion() string { n, v, _ := osRelease(); return strings.TrimSpace(n + " " + v) }

func (linux) Serial() string {
	for _, p := range []string{"/sys/class/dmi/id/product_serial", "/sys/class/dmi/id/product_uuid", "/etc/machine-id"} {
		if s := readTrim(p); s != "" && !strings.EqualFold(s, "to be filled by o.e.m.") && s != "None" {
			return s
		}
	}
	return ""
}

func netFacts() map[string]any {
	var ips, macs []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "veth") {
			continue
		}
		if m := i.HardwareAddr.String(); m != "" {
			macs = append(macs, m)
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP.String())
			}
		}
	}
	return map[string]any{"addresses": ips, "mac_addresses": macs}
}

func meminfo() map[string]uint64 {
	m := map[string]uint64{}
	for _, l := range strings.Split(readTrim("/proc/meminfo"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			m[strings.TrimSuffix(f[0], ":")] = n * 1024
		}
	}
	return m
}

func (l linux) Facts() (hw, osi, nw map[string]any) {
	cpu := ""
	for _, x := range strings.Split(readTrim("/proc/cpuinfo"), "\n") {
		if k, v, ok := strings.Cut(x, ":"); ok && strings.TrimSpace(k) == "model name" {
			cpu = strings.TrimSpace(v)
			break
		}
	}
	var fs syscall.Statfs_t
	_ = syscall.Statfs("/", &fs)
	host, _ := os.Hostname()
	return map[string]any{"manufacturer": readTrim("/sys/class/dmi/id/sys_vendor"), "model": readTrim("/sys/class/dmi/id/product_name"), "cpu_model": cpu, "memory_bytes": meminfo()["MemTotal"], "disk_total_bytes": fs.Blocks * uint64(fs.Bsize), "disk_free_bytes": fs.Bavail * uint64(fs.Bsize)},
		map[string]any{"version": l.OSVersion(), "hostname": host, "kernel": readTrim("/proc/sys/kernel/osrelease")}, netFacts()
}

// activeUser, grafik oturumundaki kullanıcıyı ve ekranını bulur.
func activeUser() (u *user.User, env []string) {
	ds, _ := filepath.Glob("/proc/[0-9]*/environ")
	for _, p := range ds {
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), "DISPLAY=") {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		uid := st.Sys().(*syscall.Stat_t).Uid
		x, err := user.LookupId(strconv.Itoa(int(uid)))
		if err != nil {
			continue
		}
		var e []string
		for _, v := range strings.Split(string(b), "\x00") {
			for _, k := range []string{"DISPLAY=", "XAUTHORITY=", "WAYLAND_DISPLAY=", "DBUS_SESSION_BUS_ADDRESS=", "XDG_RUNTIME_DIR=", "HOME=", "LANG="} {
				if strings.HasPrefix(v, k) {
					e = append(e, v)
				}
			}
		}
		return x, e
	}
	return nil, nil
}

func (linux) Users() []User {
	out := []User{}
	if u, _ := activeUser(); u != nil {
		return append(out, User{u.Username, true})
	}
	for _, l := range strings.Split(outSafe("who"), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, User{f[0], len(out) == 0})
		}
	}
	return out
}

func outSafe(name string, args ...string) string { return out(context.Background(), name, args...) }

func has(name string) bool { _, err := exec.LookPath(name); return err == nil }

func (linux) Software(ctx context.Context) ([]Software, error) {
	res := []Software{}
	parse := func(o, src string) {
		for _, l := range strings.Split(o, "\n") {
			f := strings.Split(l, "\t")
			if len(f) >= 3 && (src != "dpkg" || strings.HasPrefix(f[3], "ii")) {
				res = append(res, Software{Name: f[0], Version: f[1], Publisher: f[2], Source: src})
			}
		}
	}
	full := func(name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		b, err := exec.CommandContext(ctx, name, args...).Output()
		return strings.TrimSpace(string(b)), err
	}
	switch {
	case has("dpkg-query"):
		o, err := full("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Maintainer}\t${db:Status-Abbrev}\n")
		if err != nil {
			return nil, err
		}
		parse(o, "dpkg")
	case has("rpm"):
		o, err := full("rpm", "-qa", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\t%{VENDOR}\t\n")
		if err != nil {
			return nil, err
		}
		parse(o, "rpm")
	default:
		return nil, errors.New("paket yöneticisi bulunamadı")
	}
	return res, nil
}

func (linux) Hotfixes(context.Context) (map[string]bool, bool, error) {
	_, err := os.Stat("/var/run/reboot-required")
	return nil, err == nil, nil
}

var aptEnv = []string{"env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}

func (linux) InstallPackage(ctx context.Context, typ, file, args string) Result {
	extra := split(args)
	switch typ {
	case "deb":
		return run(ctx, time.Hour, "", aptEnv[0], append(append(append([]string{}, aptEnv[1:]...), "apt-get", "install", "-y", "--allow-downgrades", "-o", "Dpkg::Options::=--force-confold", file), extra...)...)
	case "rpm":
		if has("dnf") {
			return run(ctx, time.Hour, "", "dnf", append([]string{"install", "-y", file}, extra...)...)
		}
		return run(ctx, time.Hour, "", "rpm", append([]string{"-U", file}, extra...)...)
	case "script":
		if err := os.Chmod(file, 0o700); err != nil {
			return Result{Err: err}
		}
		return run(ctx, time.Hour, "", file, extra...)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (l linux) UninstallPackage(ctx context.Context, typ, name, file, args string) Result {
	switch typ {
	case "deb":
		return run(ctx, time.Hour, "", aptEnv[0], append(append([]string{}, aptEnv[1:]...), "apt-get", "remove", "-y", name)...)
	case "rpm":
		return run(ctx, time.Hour, "", "rpm", "-e", name)
	case "script":
		return l.InstallPackage(ctx, typ, file, args)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (l linux) InstallPatch(ctx context.Context, _ string, d Detection, _ map[string]string, file string) Result {
	var r Result
	switch {
	case file != "" && d.Type == "dpkg":
		r = l.InstallPackage(ctx, "deb", file, "")
	case file != "" && d.Type == "rpm":
		r = l.InstallPackage(ctx, "rpm", file, "")
	case d.Type == "dpkg":
		if x := run(ctx, 10*time.Minute, "", "apt-get", "update"); x.Err != nil {
			return x
		}
		r = run(ctx, time.Hour, "", aptEnv[0], append(append([]string{}, aptEnv[1:]...), "apt-get", "install", "-y", "--only-upgrade", "-o", "Dpkg::Options::=--force-confold", d.Name)...)
	case d.Type == "rpm" && has("dnf"):
		r = run(ctx, time.Hour, "", "dnf", "upgrade", "-y", d.Name)
	default:
		return Result{Exit: -1, Err: errUnsupported}
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil && r.Err == nil {
		r.Reboot = true
	}
	return r
}

func (linux) UninstallPatch(context.Context, string, Detection) Result {
	return Result{Exit: -1, Err: errors.New("Linux paket güncellemesi otomatik geri alınamaz; önceki sürümü yazılım dağıtımıyla kurun")}
}

func (linux) Reboot(min int, msg string) error {
	return run(context.Background(), time.Minute, "", "shutdown", "-r", "+"+strconv.Itoa(min), msg).Err
}

// asUser, komutu grafik oturumundaki kullanıcı kimliğiyle hazırlar.
func asUser(ctx context.Context, name string, args ...string) (*exec.Cmd, *user.User, error) {
	u, env := activeUser()
	if u == nil {
		return nil, nil, errors.New("açık bir masaüstü oturumu yok")
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(env, "PATH=/usr/local/bin:/usr/bin:/bin")
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if os.Getuid() == 0 && uid != 0 {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	}
	return c, u, nil
}

func (linux) NotifyUser(title, msg string) {
	if c, _, err := asUser(context.Background(), "notify-send", "--app-name=LMS", title, msg); err == nil {
		_ = c.Run()
	}
}

func (linux) Consent(ctx context.Context, admin, reason string, rec bool) (bool, string) {
	msg := admin + " bilgisayarınıza bağlanmak istiyor."
	if reason != "" {
		msg += "\nNeden: " + reason
	}
	if rec {
		msg += "\nOturum kaydedilecek."
	}
	for _, x := range [][]string{{"zenity", "--question", "--title=Uzaktan destek", "--ok-label=İzin ver", "--cancel-label=Reddet", "--no-markup", "--text=" + msg}, {"kdialog", "--title", "Uzaktan destek", "--yesno", msg}} {
		if !has(x[0]) {
			continue
		}
		c, u, err := asUser(ctx, x[0], x[1:]...)
		if err != nil {
			return false, ""
		}
		return c.Run() == nil, u.Username
	}
	return false, "" // onay penceresi gösterilemiyorsa bağlantı kurulmaz
}

func (linux) CaptureCommand(ctx context.Context) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c, _, err := asUser(ctx, self, "capture-helper")
	return c, err
}

const isoTable = "lms_isolate"

// Isolate, nftables ile yönetim sunucusu dışındaki tüm trafiği keser.
func (linux) Isolate(ctx context.Context, on bool, hosts []string) error {
	_ = run(ctx, 20*time.Second, "", "nft", "delete", "table", "inet", isoTable)
	if !on {
		return nil
	}
	if len(hosts) == 0 {
		return errors.New("Yönetim sunucusunun adresi çözülemedi; cihaz erişilemez kalmasın diye yalıtılmadı")
	}
	var b strings.Builder
	fmt.Fprintf(&b, `table inet %s {
 chain input {
  type filter hook input priority -300; policy drop;
  iif lo accept
  ct state established,related accept
 }
 chain forward {
  type filter hook forward priority -300; policy drop;
 }
 chain output {
  type filter hook output priority -300; policy drop;
  oif lo accept
  udp dport { 53, 67 } accept
`, isoTable)
	for _, h := range hosts {
		ip, port, _ := net.SplitHostPort(h)
		fam := "ip"
		if strings.Contains(ip, ":") {
			fam = "ip6"
		}
		fmt.Fprintf(&b, "  %s daddr %s tcp dport %s accept\n", fam, ip, port)
	}
	b.WriteString(" }\n}\n")
	r := run(ctx, 20*time.Second, b.String(), "nft", "-f", "-")
	if r.Err != nil {
		return fmt.Errorf("Ağ yalıtılamadı: %w %s", r.Err, tail(r.Log, 200))
	}
	return nil
}

func (linux) Kill(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }

func (linux) SetPassword(ctx context.Context, u, pw string) error {
	if strings.ContainsAny(u, ":\n") {
		return errors.New("Kullanıcı adı geçersiz")
	}
	r := run(ctx, time.Minute, u+":"+pw+"\n", "chpasswd") // parola komut satırında görünmez
	if r.Err != nil {
		return errors.New("Parola değiştirilemedi")
	}
	return nil
}

func boolv(m map[string]any, k string) bool   { v, _ := m[k].(bool); return v }
func numv(m map[string]any, k string) float64 { v, _ := m[k].(float64); return v }

func (linux) Enforce(ctx context.Context, m map[string]any) (bad []string) {
	if boolv(m, "firewall") {
		on := strings.Contains(out(ctx, "ufw", "status"), "Status: active") || out(ctx, "firewall-cmd", "--state") == "running"
		if !on && has("ufw") {
			on = run(ctx, time.Minute, "", "ufw", "--force", "enable").Err == nil
		} else if !on && has("firewall-cmd") {
			on = run(ctx, time.Minute, "", "systemctl", "enable", "--now", "firewalld").Err == nil
		}
		if !on {
			bad = append(bad, "Güvenlik duvarı kapalı")
		}
	}
	if boolv(m, "disk_encryption") {
		if !strings.Contains(out(ctx, "lsblk", "-rno", "TYPE"), "crypt") {
			bad = append(bad, "Disk şifrelemesi kapalı")
		}
	}
	if n := int(numv(m, "password_min_length")); n > 0 {
		if err := atomicWrite("/etc/security/pwquality.conf.d/90-lms.conf", []byte("minlen = "+strconv.Itoa(n)+"\n"), 0o644); err != nil {
			bad = append(bad, "Parola uzunluğu kuralı yazılamadı")
		}
	}
	if n := int(numv(m, "screen_lock_minutes")); n > 0 && has("dconf") {
		s := fmt.Sprintf("[org/gnome/desktop/session]\nidle-delay=uint32 %d\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n", n*60)
		e1 := atomicWrite("/etc/dconf/db/local.d/90-lms", []byte(s), 0o644)
		e2 := atomicWrite("/etc/dconf/db/local.d/locks/90-lms", []byte("/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n"), 0o644)
		if e1 != nil || e2 != nil || run(ctx, time.Minute, "", "dconf", "update").Err != nil {
			bad = append(bad, "Ekran kilidi ayarlanamadı")
		}
	}
	return
}

// BlockUSB, takılı USB depolama aygıtlarının yetkisini kaldırır; klavye/fare etkilenmez.
func (linux) BlockUSB(_ context.Context, block bool) (now []string, err error) {
	ifs, _ := filepath.Glob("/sys/bus/usb/devices/*:*/bInterfaceClass")
	for _, f := range ifs {
		if readTrim(f) != "08" {
			continue
		}
		dev := filepath.Join("/sys/bus/usb/devices", strings.SplitN(filepath.Base(filepath.Dir(f)), ":", 2)[0])
		if block && readTrim(filepath.Join(dev, "authorized")) == "1" {
			if e := os.WriteFile(filepath.Join(dev, "authorized"), []byte("0"), 0o644); e != nil {
				err = e
				continue
			}
			now = append(now, strings.TrimSpace(readTrim(filepath.Join(dev, "manufacturer"))+" "+readTrim(filepath.Join(dev, "product"))))
		}
	}
	if !block {
		ds, _ := filepath.Glob("/sys/bus/usb/devices/*/authorized")
		for _, d := range ds {
			if readTrim(d) == "0" {
				_ = os.WriteFile(d, []byte("1"), 0o644)
			}
		}
	}
	return
}

func (linux) Processes() ([]Proc, error) {
	es, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	names, ppid, uids := map[int]string{}, map[int]int{}, map[int]string{}
	for _, e := range es {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b := readTrim("/proc/" + e.Name() + "/status")
		for _, l := range strings.Split(b, "\n") {
			k, v, _ := strings.Cut(l, ":")
			switch k {
			case "Name":
				names[pid] = strings.TrimSpace(v)
			case "PPid":
				ppid[pid], _ = strconv.Atoi(strings.TrimSpace(v))
			case "Uid":
				if f := strings.Fields(v); len(f) > 0 {
					uids[pid] = f[0]
				}
			}
		}
	}
	out := make([]Proc, 0, len(names))
	for pid, n := range names {
		if ppid[pid] == 2 || pid == 2 { // çekirdek iş parçacıkları
			continue
		}
		out = append(out, Proc{PID: pid, Name: n, Parent: names[ppid[pid]], User: uids[pid]})
	}
	return out, nil
}

func (linux) CommandLine(pid int) string {
	return strings.TrimSpace(strings.ReplaceAll(readTrim("/proc/"+strconv.Itoa(pid)+"/cmdline"), "\x00", " "))
}

func (linux) Health(ctx context.Context) map[string]any {
	m := map[string]any{}
	if s := out(ctx, "systemd-analyze", "time"); strings.Contains(s, "= ") {
		if d, err := time.ParseDuration(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(strings.SplitN(strings.SplitN(s, "= ", 2)[1], "\n", 2)[0]), "min", "m"), " ", "")); err == nil {
			m["boot_ms"] = d.Milliseconds()
		}
	}
	mi := meminfo()
	if t := mi["MemTotal"]; t > 0 {
		m["memory_percent"] = float64(100*(t-mi["MemAvailable"])) / float64(t)
	}
	if f := strings.Fields(readTrim("/proc/loadavg")); len(f) > 1 {
		l, _ := strconv.ParseFloat(f[1], 64)
		n, _ := strconv.Atoi(outSafe("nproc"))
		m["cpu_percent"] = min(100, 100*l/float64(max(n, 1)))
	}
	n := 0
	cs, _ := filepath.Glob("/var/crash/*.crash")
	for _, c := range cs {
		if st, err := os.Stat(c); err == nil && time.Since(st.ModTime()) < time.Hour {
			n++
		}
	}
	m["crash_count"] = n
	return m
}
