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
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type win struct{}

func Native() Platform { return win{} }

// DPAPI (LocalMachine): anahtar dosyası başka bilgisayara kopyalansa da açılamaz.
func dpapi(b []byte, enc bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("boş veri")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var o windows.DataBlob
	var err error
	if enc {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &o)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &o)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(o.Data)))
	return append([]byte(nil), unsafe.Slice(o.Data, o.Size)...), nil
}
func protect(b []byte) ([]byte, error)   { return dpapi(b, true) }
func unprotect(b []byte) ([]byte, error) { return dpapi(b, false) }

func ps(ctx context.Context, timeout time.Duration, stdin, script string) Result {
	return run(ctx, timeout, stdin, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ErrorActionPreference='Stop';"+script)
}

func psJSON[T any](script string) (T, error) {
	var v T
	r := ps(context.Background(), 2*time.Minute, "", script)
	if r.Err != nil {
		return v, r.Err
	}
	return v, json.Unmarshal([]byte(r.Log), &v)
}

func regStr(k registry.Key, path, name string) string {
	h, err := registry.OpenKey(k, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer h.Close()
	s, _, _ := h.GetStringValue(name)
	return s
}

const cv = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

func (win) OSVersion() string {
	n, _ := strconv.Atoi(regStr(registry.LOCAL_MACHINE, cv, "CurrentBuildNumber"))
	prod, disp := regStr(registry.LOCAL_MACHINE, cv, "ProductName"), regStr(registry.LOCAL_MACHINE, cv, "DisplayVersion")
	if strings.Contains(prod, "Server") {
		return strings.TrimSpace(strings.TrimPrefix(prod, "Windows ") + " " + disp)
	}
	if n >= 22000 {
		return strings.TrimSpace("11 " + disp)
	}
	return strings.TrimSpace("10 " + disp)
}

func (win) Serial() string {
	r := ps(context.Background(), time.Minute, "", "(Get-CimInstance Win32_BIOS).SerialNumber")
	return strings.TrimSpace(r.Log)
}

func netFacts() map[string]any {
	var ips, macs []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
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

func (w win) Facts() (hw, osi, nw map[string]any) {
	hw, _ = psJSON[map[string]any](`$c=Get-CimInstance Win32_ComputerSystem;$p=Get-CimInstance Win32_Processor|Select -First 1;$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'";@{manufacturer=$c.Manufacturer;model=$c.Model;cpu_model=$p.Name.Trim();memory_bytes=$c.TotalPhysicalMemory;disk_total_bytes=$d.Size;disk_free_bytes=$d.FreeSpace}|ConvertTo-Json -Compress`)
	if hw == nil {
		hw = map[string]any{}
	}
	host, _ := os.Hostname()
	return hw, map[string]any{"version": w.OSVersion(), "hostname": host, "build": regStr(registry.LOCAL_MACHINE, cv, "CurrentBuildNumber")}, netFacts()
}

func (win) Users() []User {
	r := ps(context.Background(), time.Minute, "", "(Get-CimInstance Win32_ComputerSystem).UserName")
	u := strings.TrimSpace(r.Log)
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if r.Err != nil || u == "" {
		return []User{}
	}
	return []User{{u, true}}
}

func (win) Software(context.Context) ([]Software, error) {
	res, seen := []Software{}, map[string]bool{}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		const p = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.ENUMERATE_SUB_KEYS|view)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			h, err := registry.OpenKey(registry.LOCAL_MACHINE, p+`\`+s, registry.QUERY_VALUE|view)
			if err != nil {
				continue
			}
			get := func(n string) string { v, _, _ := h.GetStringValue(n); return strings.TrimSpace(v) }
			name, ver := get("DisplayName"), get("DisplayVersion")
			sys, _, _ := h.GetIntegerValue("SystemComponent")
			d := get("InstallDate")
			if len(d) == 8 {
				d = d[:4] + "-" + d[4:6] + "-" + d[6:]
			} else {
				d = ""
			}
			if name != "" && sys != 1 && get("ParentKeyName") == "" && !seen[name] {
				seen[name] = true
				res = append(res, Software{name, ver, get("Publisher"), d, "registry"})
			}
			h.Close()
		}
	}
	return res, nil
}

func (win) Hotfixes(ctx context.Context) (map[string]bool, bool, error) {
	// WUA geçmişi, Get-HotFix'in göstermediği toplu güncelleştirmeleri de içerir.
	r := ps(ctx, 5*time.Minute, "", `$k=@{};Get-HotFix|%{$k[$_.HotFixID]=1};$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$n=$s.GetTotalHistoryCount();if($n){$s.QueryHistory(0,$n)|?{$_.ResultCode -eq 2 -and $_.Operation -eq 1}|%{if($_.Title -match 'KB\d+'){$k[$Matches[0]]=1}}};$k.Keys -join "`+"`n"+`"`)
	if r.Err != nil {
		return nil, false, r.Err
	}
	m := map[string]bool{}
	for _, l := range strings.Fields(r.Log) {
		m[strings.ToUpper(l)] = true
	}
	return m, rebootPending(), nil
}

func rebootPending() bool {
	for _, p := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			k.Close()
			return true
		}
	}
	return false
}

// msiResult, Windows Installer çıkış kodlarını yorumlar (3010/1641: başarılı, yeniden başlatma gerekli).
func msiResult(r Result) Result {
	switch r.Exit {
	case 3010, 1641:
		r.Err, r.Reboot = nil, true
	case 2359302, 1638: // zaten kurulu
		r.Err = nil
	}
	return r
}

func (win) InstallPackage(ctx context.Context, typ, file, args string) Result {
	switch typ {
	case "msi":
		log := file + ".log"
		r := msiResult(run(ctx, 2*time.Hour, "", "msiexec.exe", append([]string{"/i", file, "/qn", "/norestart", "/l*v", log}, split(args)...)...))
		if b, err := os.ReadFile(log); err == nil {
			r.Log += tail(strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", ""), ""), 32<<10)
			_ = os.Remove(log)
		}
		return r
	case "exe":
		return msiResult(run(ctx, 2*time.Hour, "", file, split(args)...))
	case "script":
		p := file + ".ps1"
		if err := os.Rename(file, p); err != nil {
			return Result{Exit: -1, Err: err}
		}
		defer os.Remove(p)
		return run(ctx, 2*time.Hour, "", "powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", p}, split(args)...)...)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (w win) UninstallPackage(ctx context.Context, typ, _, file, args string) Result {
	switch typ {
	case "msi":
		return msiResult(run(ctx, 2*time.Hour, "", "msiexec.exe", append([]string{"/x", file, "/qn", "/norestart"}, split(args)...)...))
	case "exe", "script":
		return w.InstallPackage(ctx, typ, file, args)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (w win) InstallPatch(ctx context.Context, vendorID string, d Detection, opt map[string]string, file string) Result {
	if d.Type == "app" {
		typ := opt["package_type"]
		if typ == "" {
			typ = "msi"
		}
		return w.InstallPackage(ctx, typ, file, opt["args"])
	}
	kb := strings.TrimPrefix(strings.ToUpper(d.Name), "KB")
	if _, err := strconv.Atoi(kb); err != nil {
		return Result{Exit: -1, Err: errors.New("KB numarası geçersiz")}
	}
	if file != "" {
		msu := file + ".msu"
		if err := os.Rename(file, msu); err != nil {
			return Result{Exit: -1, Err: err}
		}
		defer os.Remove(msu)
		return msiResult(run(ctx, 3*time.Hour, "", "wusa.exe", msu, "/quiet", "/norestart"))
	}
	// İçerik merkezde değilse Windows Update aracısı (WSUS ya da Microsoft) üzerinden yalnızca bu KB kurulur.
	r := ps(ctx, 3*time.Hour, "", `$kb='`+kb+`';$se=New-Object -ComObject Microsoft.Update.Session;$f=$se.CreateUpdateSearcher().Search('IsInstalled=0').Updates;$c=New-Object -ComObject Microsoft.Update.UpdateColl;foreach($u in $f){if($u.KBArticleIDs -contains $kb){if(-not $u.EulaAccepted){$u.AcceptEula()};[void]$c.Add($u)}};if($c.Count -eq 0){Write-Output 'Windows Update bu KB''yi bu cihaza sunmuyor';exit 4};$d=$se.CreateUpdateDownloader();$d.Updates=$c;[void]$d.Download();$i=$se.CreateUpdateInstaller();$i.Updates=$c;$r=$i.Install();Write-Output ("sonuc="+$r.ResultCode+" hresult="+$r.HResult);if($r.ResultCode -ne 2){exit 5};if($r.RebootRequired){exit 3010}`)
	return msiResult(r)
}

func (win) UninstallPatch(ctx context.Context, _ string, d Detection) Result {
	if d.Type != "kb" {
		return Result{Exit: -1, Err: errUnsupported}
	}
	return msiResult(run(ctx, 2*time.Hour, "", "wusa.exe", "/uninstall", "/kb:"+strings.TrimPrefix(strings.ToUpper(d.Name), "KB"), "/quiet", "/norestart"))
}

func (win) Reboot(min int, msg string) error {
	return run(context.Background(), time.Minute, "", "shutdown.exe", "/r", "/t", strconv.Itoa(min*60), "/d", "p:2:17", "/c", msg).Err
}

var (
	wts         = windows.NewLazySystemDLL("wtsapi32.dll")
	sendMessage = wts.NewProc("WTSSendMessageW")
)

// messageBox, servis oturumundan etkin kullanıcının masaüstünde pencere gösterir ve yanıtını döndürür.
func messageBox(title, text string, style, timeoutSec uint32, wait bool) (uint32, bool) {
	ses := windows.WTSGetActiveConsoleSessionId()
	if ses == 0xFFFFFFFF {
		return 0, false
	}
	t, _ := windows.UTF16FromString(title)
	m, _ := windows.UTF16FromString(text)
	var resp uint32
	w := uintptr(0)
	if wait {
		w = 1
	}
	r, _, _ := sendMessage.Call(0, uintptr(ses), uintptr(unsafe.Pointer(&t[0])), uintptr((len(t)-1)*2), uintptr(unsafe.Pointer(&m[0])), uintptr((len(m)-1)*2), uintptr(style), uintptr(timeoutSec), uintptr(unsafe.Pointer(&resp)), w)
	return resp, r != 0
}

func (win) NotifyUser(title, msg string) { messageBox(title, msg, 0x40|0x10000, 300, false) }

func (w win) Consent(ctx context.Context, admin, reason string, rec bool) (bool, string) {
	msg := admin + " bilgisayarınıza bağlanmak istiyor.\r\n"
	if reason != "" {
		msg += "Neden: " + reason + "\r\n"
	}
	if rec {
		msg += "Oturum kaydedilecek.\r\n"
	}
	r, ok := messageBox("Uzaktan destek", msg+"\r\nİzin veriyor musunuz?", 0x4|0x20|0x100|0x40000, 110, true) // Evet/Hayır, varsayılan Hayır
	u := w.Users()
	if !ok || r != 6 || len(u) == 0 {
		return false, ""
	}
	return true, u[0].Username
}

// CaptureCommand, yakalama yardımcısını etkin kullanıcının oturumunda (winsta0\default) başlatacak komutu hazırlar.
func (win) CaptureCommand(ctx context.Context) (*exec.Cmd, error) {
	ses := windows.WTSGetActiveConsoleSessionId()
	if ses == 0xFFFFFFFF {
		return nil, errors.New("açık bir masaüstü oturumu yok")
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(ses, &tok); err != nil {
		return nil, fmt.Errorf("kullanıcı oturumuna erişilemedi: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, self, "capture-helper")
	c.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(tok), HideWindow: true}
	return c, nil
}

const isoRule = "LMS-Yalitim"

func (win) Isolate(ctx context.Context, on bool, hosts []string) error {
	state := filepath.Join(os.Getenv("ProgramData"), "LMS", "firewall-before.wfw")
	if !on {
		if _, err := os.Stat(state); err != nil {
			return nil
		}
		if r := run(ctx, time.Minute, "", "netsh.exe", "advfirewall", "import", state); r.Err != nil {
			return errors.New("Güvenlik duvarı eski hâline döndürülemedi")
		}
		return os.Remove(state)
	}
	if len(hosts) == 0 {
		return errors.New("Yönetim sunucusunun adresi çözülemedi; cihaz erişilemez kalmasın diye yalıtılmadı")
	}
	if _, err := os.Stat(state); err != nil {
		if r := run(ctx, time.Minute, "", "netsh.exe", "advfirewall", "export", state); r.Err != nil {
			return errors.New("Güvenlik duvarı ayarları yedeklenemedi")
		}
	}
	var ips []string
	port := "443"
	for _, h := range hosts {
		ip, p, _ := net.SplitHostPort(h)
		ips, port = append(ips, ip), p
	}
	for _, a := range [][]string{
		{"advfirewall", "firewall", "set", "rule", "name=all", "new", "enable=no"},
		{"advfirewall", "firewall", "add", "rule", "name=" + isoRule, "dir=out", "action=allow", "protocol=TCP", "remoteip=" + strings.Join(ips, ","), "remoteport=" + port},
		{"advfirewall", "firewall", "add", "rule", "name=" + isoRule + "-DNS", "dir=out", "action=allow", "protocol=UDP", "remoteport=53"},
		{"advfirewall", "firewall", "add", "rule", "name=" + isoRule + "-DHCP", "dir=out", "action=allow", "protocol=UDP", "localport=68", "remoteport=67"},
		{"advfirewall", "set", "allprofiles", "state", "on"},
		{"advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"}} {
		if r := run(ctx, 2*time.Minute, "", "netsh.exe", a...); r.Err != nil {
			_ = win{}.Isolate(ctx, false, nil)
			return errors.New("Ağ yalıtılamadı")
		}
	}
	return nil
}

func (win) Kill(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

func (win) SetPassword(ctx context.Context, u, pw string) error {
	r := ps(ctx, time.Minute, u+"\n"+pw+"\n", `$u=[Console]::In.ReadLine();$p=[Console]::In.ReadLine();Set-LocalUser -Name $u -Password (ConvertTo-SecureString $p -AsPlainText -Force)`)
	if r.Err != nil {
		return errors.New("Parola değiştirilemedi")
	}
	return nil
}

func boolv(m map[string]any, k string) bool   { v, _ := m[k].(bool); return v }
func numv(m map[string]any, k string) float64 { v, _ := m[k].(float64); return v }

func (win) Enforce(ctx context.Context, m map[string]any) (bad []string) {
	if boolv(m, "firewall") {
		if r := run(ctx, time.Minute, "", "netsh.exe", "advfirewall", "set", "allprofiles", "state", "on"); r.Err != nil {
			bad = append(bad, "Güvenlik duvarı açılamadı")
		}
	}
	if boolv(m, "disk_encryption") {
		r := ps(ctx, time.Minute, "", `(Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'").ProtectionStatus`)
		if r.Err != nil || strings.TrimSpace(r.Log) != "1" {
			bad = append(bad, "Disk şifrelemesi (BitLocker) kapalı")
		}
	}
	if n := int(numv(m, "password_min_length")); n > 0 {
		if r := run(ctx, time.Minute, "", "net.exe", "accounts", "/minpwlen:"+strconv.Itoa(min(n, 14))); r.Err != nil {
			bad = append(bad, "Parola uzunluğu ayarlanamadı")
		}
	}
	if n := uint32(numv(m, "screen_lock_minutes")); n > 0 {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.SET_VALUE|registry.WOW64_64KEY)
		if err == nil {
			err = k.SetDWordValue("InactivityTimeoutSecs", n*60)
			k.Close()
		}
		if err != nil {
			bad = append(bad, "Ekran kilidi ayarlanamadı")
		}
	}
	return
}

// BlockUSB, USB depolama sürücüsünü devre dışı bırakır ve takılı olanları çıkarır.
func (win) BlockUSB(ctx context.Context, block bool) ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\USBSTOR`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	want := uint32(3)
	if block {
		want = 4
	}
	if v, _, err := k.GetIntegerValue("Start"); err != nil || uint32(v) != want {
		if err := k.SetDWordValue("Start", want); err != nil {
			return nil, err
		}
	}
	if !block {
		return nil, nil
	}
	h, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\USBSTOR\Enum`, registry.QUERY_VALUE)
	if err != nil {
		return nil, nil // takılı USB depolama yok
	}
	defer h.Close()
	n, _, _ := h.GetIntegerValue("Count")
	var names []string
	for i := uint64(0); i < n; i++ {
		id, _, err := h.GetStringValue(strconv.FormatUint(i, 10))
		if err != nil {
			continue
		}
		if r := run(ctx, time.Minute, "", "pnputil.exe", "/remove-device", id); r.Err == nil {
			names = append(names, id)
		}
	}
	return names, nil
}

func (win) Processes() ([]Proc, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	names, parent := map[int]string{}, map[int]int{}
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		pid := int(e.ProcessID)
		names[pid], parent[pid] = windows.UTF16ToString(e.ExeFile[:]), int(e.ParentProcessID)
	}
	res := make([]Proc, 0, len(names))
	for pid, n := range names {
		if pid > 4 {
			res = append(res, Proc{PID: pid, Name: n, Parent: names[parent[pid]]})
		}
	}
	return res, nil
}

// watched: komut satırı yalnızca kötüye kullanılan araçlar için sorgulanır (WMI sorgusu pahalıdır).
var watched = map[string]bool{"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "vssadmin.exe": true, "wmic.exe": true, "mshta.exe": true, "wscript.exe": true, "cscript.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "procdump.exe": true, "procdump64.exe": true, "psexec.exe": true, "net.exe": true, "schtasks.exe": true}

func (win) CommandLine(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
	windows.CloseHandle(h)
	if err != nil {
		return ""
	}
	path := windows.UTF16ToString(buf[:n])
	if !watched[strings.ToLower(filepath.Base(path))] {
		return path
	}
	r := ps(context.Background(), 20*time.Second, "", `(Get-CimInstance Win32_Process -Filter 'ProcessId=`+strconv.Itoa(pid)+`').CommandLine`)
	if s := strings.TrimSpace(r.Log); r.Err == nil && s != "" {
		return s
	}
	return path
}

func (win) Health(context.Context) map[string]any {
	m, err := psJSON[map[string]any](`$s=(Get-Date).AddHours(-1);function c($l,$i){try{@(Get-WinEvent -FilterHashtable @{LogName=$l;Id=$i;StartTime=$s} -ErrorAction Stop).Count}catch{0}};$o=Get-CimInstance Win32_OperatingSystem;$b=$null;try{$x=[xml](Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100} -MaxEvents 1 -ErrorAction Stop).ToXml();$b=[int](($x.Event.EventData.Data|?{$_.Name -eq 'BootTime'}).'#text')}catch{};@{boot_ms=$b;crash_count=(c 'Application' 1000);hang_count=(c 'Application' 1002);cpu_percent=(Get-CimInstance Win32_Processor|Measure LoadPercentage -Average).Average;memory_percent=100*(1-$o.FreePhysicalMemory/$o.TotalVisibleMemorySize)}|ConvertTo-Json -Compress`)
	if err != nil {
		return nil
	}
	return m
}
