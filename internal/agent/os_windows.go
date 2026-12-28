package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type win struct{}

func Native() Platform { return win{} }

// startup, servise görünmez bir UTF-8 konsolu açar. Alt süreçler (PowerShell, netsh, msiexec) bunu devralır;
// yoksa çıktılarındaki Türkçe karakterler servis hesabının eski kod sayfasında kaybolur.
func startup() {
	k := windows.NewLazySystemDLL("kernel32.dll")
	if r, _, _ := k.NewProc("AllocConsole").Call(); r != 0 {
		_, _, _ = k.NewProc("SetConsoleOutputCP").Call(65001)
		_, _, _ = k.NewProc("SetConsoleCP").Call(65001)
	}
}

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
	if r.Err != nil {
		return ""
	}
	return strings.TrimSpace(r.Log)
}

func (w win) Facts() (hw, osi, nw map[string]any) {
	hw, _ = psJSON[map[string]any](`$c=Get-CimInstance Win32_ComputerSystem;$p=Get-CimInstance Win32_Processor|Select -First 1;$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'";@{manufacturer=$c.Manufacturer;model=$c.Model;cpu_model=$p.Name.Trim();memory_bytes=$c.TotalPhysicalMemory;disk_total_bytes=$d.Size;disk_free_bytes=$d.FreeSpace}|ConvertTo-Json -Compress`)
	if hw == nil {
		hw = map[string]any{}
	}
	host, _ := os.Hostname()
	return hw, map[string]any{"version": w.OSVersion(), "hostname": host, "build": regStr(registry.LOCAL_MACHINE, cv, "CurrentBuildNumber")}, netFacts()
}

// sessions, oturum açmış kullanıcıları verir; etkin olan (konsol ya da uzak masaüstü) başta gelir.
func sessions() (ids []uint32, users []string) {
	var p *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &p, &n) != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	console := windows.WTSGetActiveConsoleSessionId()
	for _, x := range unsafe.Slice(p, n) {
		if x.State != windows.WTSActive {
			continue
		}
		var buf *uint16
		var size uint32
		const userName = 5 // WTSUserName
		if ok, _, _ := querySession.Call(0, uintptr(x.SessionID), userName, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size))); ok == 0 {
			continue
		}
		u := windows.UTF16PtrToString(buf)
		windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
		if u == "" {
			continue // oturum açma ekranı
		}
		if x.SessionID == console {
			ids, users = append([]uint32{x.SessionID}, ids...), append([]string{u}, users...)
		} else {
			ids, users = append(ids, x.SessionID), append(users, u)
		}
	}
	return
}

func (win) Users() []User {
	res := []User{}
	_, us := sessions()
	for i, u := range us {
		res = append(res, User{u, i == 0})
	}
	return res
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
	file, err := withExt(file, map[string]string{"msi": ".msi", "exe": ".exe", "script": ".ps1"}[typ])
	if err != nil {
		return Result{Exit: -1, Err: err}
	}
	defer os.Remove(file)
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
		return run(ctx, 2*time.Hour, "", "powershell.exe", append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file}, split(args)...)...)
	}
	return Result{Exit: -1, Err: errUnsupported}
}

func (w win) UninstallPackage(ctx context.Context, typ, _, file, args string) Result {
	switch typ {
	case "msi":
		file, err := withExt(file, ".msi")
		if err != nil {
			return Result{Exit: -1, Err: err}
		}
		defer os.Remove(file)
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
	kb := strings.TrimPrefix(strings.ToUpper(d.Name), "KB")
	if _, err := strconv.Atoi(kb); err != nil {
		return Result{Exit: -1, Err: errors.New("KB numarası geçersiz")}
	}
	// wusa /uninstall /quiet yeni Windows sürümlerinde sessizce hiçbir şey yapmaz; paket DISM ile kaldırılır.
	r := ps(ctx, 2*time.Hour, "", `$kb='KB`+kb+`';$p=@(Get-WindowsPackage -Online|?{$_.PackageState -eq 'Installed'}|?{$_.PackageName -match $kb -or ($_.PackageName -match 'RollupFix' -and (Get-WindowsPackage -Online -PackageName $_.PackageName).SupportInformation -match $kb.Substring(2))});if(-not $p){Write-Output "$kb kaldırılabilir bir paket olarak bulunamadı";exit 4};$re=$false;foreach($x in $p){$r=Remove-WindowsPackage -Online -NoRestart -PackageName $x.PackageName;if($r.RestartNeeded){$re=$true}};if($re){exit 3010}`)
	return msiResult(r)
}

func (win) Reboot(min int, msg string) error {
	return run(context.Background(), time.Minute, "", "shutdown.exe", "/r", "/t", strconv.Itoa(min*60), "/d", "p:2:17", "/c", msg).Err
}

var (
	wts          = windows.NewLazySystemDLL("wtsapi32.dll")
	sendMessage  = wts.NewProc("WTSSendMessageW")
	querySession = wts.NewProc("WTSQuerySessionInformationW")
)

// messageBox, servis oturumundan etkin kullanıcının masaüstünde pencere gösterir ve yanıtını döndürür.
func messageBox(title, text string, style, timeoutSec uint32, wait bool) (uint32, string) {
	ids, us := sessions()
	if len(ids) == 0 {
		return 0, ""
	}
	t, _ := windows.UTF16FromString(title)
	m, _ := windows.UTF16FromString(text)
	var resp uint32
	w := uintptr(0)
	if wait {
		w = 1
	}
	r, _, _ := sendMessage.Call(0, uintptr(ids[0]), uintptr(unsafe.Pointer(&t[0])), uintptr((len(t)-1)*2), uintptr(unsafe.Pointer(&m[0])), uintptr((len(m)-1)*2), uintptr(style), uintptr(timeoutSec), uintptr(unsafe.Pointer(&resp)), w)
	if r == 0 {
		return 0, ""
	}
	return resp, us[0]
}

func (win) NotifyUser(title, msg string) { messageBox(title, msg, 0x40|0x10000, 300, false) }

func (win) Consent(_ context.Context, admin, reason string, rec bool) (bool, string) {
	msg := tr("%s bilgisayarınıza bağlanmak istiyor.", admin) + "\r\n"
	if reason != "" {
		msg += tr("Neden: %s", reason) + "\r\n"
	}
	if rec {
		msg += tr("Oturum kaydedilecek.") + "\r\n"
	}
	const yes = 6
	r, u := messageBox(tr("Uzaktan destek"), msg+"\r\n"+tr("İzin veriyor musunuz?"), 0x4|0x20|0x100|0x40000, 110, true) // Evet/Hayır, varsayılan Hayır
	return r == yes && u != "", u
}

// Capture, yakalama yardımcısını etkin kullanıcının masaüstünde (winsta0\default) başlatır. Servis 0 numaralı
// oturumda çalıştığı için ekranı kendisi göremez; os/exec masaüstü seçemediğinden süreç burada elle açılır.
func (win) Capture(ctx context.Context) (*capture, error) {
	ids, _ := sessions()
	if len(ids) == 0 {
		return nil, errNoDesktop
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(ids[0], &tok); err != nil {
		if inOwnSession(ids[0]) { // servis değil, kullanıcının oturumunda elle çalıştırılmış
			self, err := os.Executable()
			if err != nil {
				return nil, err
			}
			return startCapture(exec.CommandContext(ctx, self, "capture-helper", langName()))
		}
		return nil, fmt.Errorf("kullanıcı oturumuna erişilemedi: %w", err)
	}
	tok = highIntegrity(tok)
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	inR, inW, e1 := os.Pipe()
	outR, outW, e2 := os.Pipe()
	errR, errW, e3 := os.Pipe()
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, err
	}
	child := []windows.Handle{windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), windows.Handle(errW.Fd())}
	closeChild := func() { inR.Close(); outW.Close(); errW.Close() }
	fail := func(err error) (*capture, error) {
		closeChild()
		inW.Close()
		outR.Close()
		errR.Close()
		return nil, fmt.Errorf("ekran yakalama başlatılamadı: %w", err)
	}
	for _, h := range child {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return fail(err)
		}
	}
	al, err := windows.NewProcThreadAttributeList(1) // yalnızca bu üç uç devralınır
	if err != nil {
		return fail(err)
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&child[0]), uintptr(len(child))*unsafe.Sizeof(child[0])); err != nil {
		return fail(err)
	}
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return fail(err)
	}
	defer windows.DestroyEnvironmentBlock(env)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	app, _ := windows.UTF16PtrFromString(self)
	cmd, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{self, "capture-helper", langName()}))
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List(), StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Desktop: desk, Flags: windows.STARTF_USESTDHANDLES, StdInput: child[0], StdOutput: child[1], StdErr: child[2]}}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, true, windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT, env, nil, &si.StartupInfo, &pi); err != nil {
		return fail(err)
	}
	closeChild()
	windows.CloseHandle(pi.Thread)
	return &capture{In: inW, Out: outR, Err: errR, Stop: func() {
		_ = inW.Close()
		_ = windows.TerminateProcess(pi.Process, 0)
		_, _ = windows.WaitForSingleObject(pi.Process, 5000)
		_ = windows.CloseHandle(pi.Process)
		_ = outR.Close()
		_ = errR.Close()
	}}, nil
}

// highIntegrity, kullanıcının anahtarını yetkisini artırmadan "yüksek" bütünlük düzeyine taşır. Windows, yönetici
// olarak açılmış pencerelere daha düşük düzeyden gelen tıklama ve tuşları sessizce yok sayar.
func highIntegrity(t windows.Token) windows.Token {
	var d windows.Token
	if windows.DuplicateTokenEx(t, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &d) != nil {
		return t
	}
	sid, err := windows.CreateWellKnownSid(windows.WinHighLabelSid)
	if err == nil {
		l := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
		err = windows.SetTokenInformation(d, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&l)), l.Size())
	}
	if err != nil { // denetim yine çalışır, yalnızca yönetici olarak açılmış pencerelere tıklanamaz
		slog.Warn("bütünlük düzeyi yükseltilemedi", "err", err)
		d.Close()
		return t
	}
	t.Close()
	return d
}

func inOwnSession(id uint32) bool {
	var s uint32
	return windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &s) == nil && s == id
}

// SecureDir, veri klasörünü yalnızca SYSTEM ve yöneticilere açar. ProgramData altındaki klasörler varsayılan
// olarak bütün kullanıcılara açıktır; o hâlde herkes cihaz anahtarını okuyabilir, indirilen kurulum dosyasını değiştirebilirdi.
func SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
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
		if port = p; !net.ParseIP(ip).IsLoopback() { // geri döngü adresi süzülmez, netsh de kabul etmez
			ips = append(ips, ip)
		}
	}
	allow := [][]string{}
	if len(ips) > 0 {
		allow = append(allow, []string{"advfirewall", "firewall", "add", "rule", "name=" + isoRule, "dir=out", "action=allow", "protocol=TCP", "remoteip=" + strings.Join(ips, ","), "remoteport=" + port})
	}
	for _, a := range append(append([][]string{{"advfirewall", "firewall", "set", "rule", "name=all", "new", "enable=no"}}, allow...), [][]string{
		{"advfirewall", "firewall", "add", "rule", "name=" + isoRule + "-DNS", "dir=out", "action=allow", "protocol=UDP", "remoteport=53"},
		{"advfirewall", "firewall", "add", "rule", "name=" + isoRule + "-DHCP", "dir=out", "action=allow", "protocol=UDP", "localport=68", "remoteport=67"},
		{"advfirewall", "set", "allprofiles", "state", "on"},
		{"advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"}}...) {
		if r := run(ctx, 5*time.Minute, "", "netsh.exe", a...); r.Err != nil {
			_ = win{}.Isolate(ctx, false, nil)
			return fmt.Errorf("Ağ yalıtılamadı: %s", r.Log)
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

// watched: komut satırı yalnızca kötüye kullanılan araçlar için gönderilir; diğerlerinde dosya yolu yeterlidir (KVKK: veri minimizasyonu).
var watched = map[string]bool{"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "vssadmin.exe": true, "wmic.exe": true, "mshta.exe": true, "wscript.exe": true, "cscript.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "procdump.exe": true, "procdump64.exe": true, "psexec.exe": true, "net.exe": true, "schtasks.exe": true}

func (win) CommandLine(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	defer windows.CloseHandle(h)
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	path := windows.UTF16ToString(buf[:n])
	if !watched[strings.ToLower(filepath.Base(path))] {
		return path
	}
	if c := commandLine(h); c != "" {
		return c
	}
	return path
}

// commandLine, süreç kapanmadan yetişmek için doğrudan çekirdekten okur (UNICODE_STRING ve ardından metin).
func commandLine(h windows.Handle) string {
	for n := uint32(4 << 10); n <= 128<<10; {
		b := make([]uint64, n/8) // yapı işaretçi hizası ister
		var need uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&b[0]), n, &need)
		if err == nil {
			return strings.TrimSpace((*windows.NTUnicodeString)(unsafe.Pointer(&b[0])).String())
		}
		if need <= n {
			return ""
		}
		n = (need + 15) &^ 7
	}
	return ""
}

func (win) Health(context.Context) map[string]any {
	m, err := psJSON[map[string]any](`$s=(Get-Date).AddHours(-1);function c($l,$i){try{@(Get-WinEvent -FilterHashtable @{LogName=$l;Id=$i;StartTime=$s} -ErrorAction Stop).Count}catch{0}};$o=Get-CimInstance Win32_OperatingSystem;$b=$null;try{$x=[xml](Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100} -MaxEvents 1 -ErrorAction Stop).ToXml();$b=[int](($x.Event.EventData.Data|?{$_.Name -eq 'BootTime'}).'#text')}catch{};@{boot_ms=$b;crash_count=(c 'Application' 1000);hang_count=(c 'Application' 1002);cpu_percent=(Get-CimInstance Win32_Processor|Measure LoadPercentage -Average).Average;memory_percent=100*(1-$o.FreePhysicalMemory/$o.TotalVisibleMemorySize)}|ConvertTo-Json -Compress`)
	if err != nil {
		return nil
	}
	return m
}
