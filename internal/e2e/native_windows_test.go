package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/kurum/lms/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

const pkgExt, pkgType = ".msi", "msi"

var dataDir = filepath.Join(os.Getenv("ProgramData"), "LMS")
var binPath = filepath.Join(os.Getenv("ProgramFiles"), "LMS", "lms-agent.exe")

func psh(script string) string {
	return sh("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"+script)
}

func msi(args ...string) (string, error) {
	log := filepath.Join(os.TempDir(), "lms-msi.log")
	b, err := exec.Command("msiexec.exe", append(args, "/qn", "/norestart", "/l*v", log)...).CombinedOutput()
	if err != nil {
		l, _ := os.ReadFile(log)
		s := strings.ReplaceAll(string(l), "\x00", "")
		return string(b) + s[max(0, len(s)-6000):], err
	}
	return "", nil
}

func installNative(t *testing.T, server, code, ca string) {
	pkg := os.Getenv("LMS_AGENT_PKG")
	if o, err := msi("/i", pkg, "SERVER="+server, "CODE="+code, "CA="+ca); err != nil {
		t.Fatalf("MSI: %v\n%s", err, o)
	}
	l, _ := os.ReadFile(filepath.Join(os.TempDir(), "lms-msi.log"))
	if strings.Contains(strings.ReplaceAll(string(l), "\x00", ""), code) {
		t.Error("kayıt kodu MSI günlüğüne yazıldı")
	}
}

func uninstallNative(t *testing.T) {
	if _, err := os.Stat(binPath); err != nil {
		return
	}
	if o, err := msi("/x", os.Getenv("LMS_AGENT_PKG")); err != nil {
		t.Errorf("MSI kaldırma: %v\n%s", err, o)
	}
}

func servicePID() int {
	m, err := mgr.Connect()
	if err != nil {
		return 0
	}
	defer m.Disconnect()
	s, err := m.OpenService("LMSAgent")
	if err != nil {
		return 0
	}
	defer s.Close()
	q, err := s.Query()
	if err != nil {
		return 0
	}
	return int(q.ProcessId)
}

func listening(pid int) string {
	return psh(fmt.Sprintf("@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue|?{$_.OwningProcess -eq %d}|%%{$_.LocalPort}) -join ',';exit 0", pid))
}

// Sıradan kullanıcılar cihaz anahtarını okuyamamalı, indirilen paketi değiştirememeli.
func checkDataDir(t *testing.T) {
	for _, p := range []string{dataDir, filepath.Join(dataDir, "device.key"), filepath.Join(dataDir, "agent.db")} {
		a := sh("icacls.exe", p)
		t.Log(a)
		for _, bad := range []string{"Users", "Everyone", "Authenticated"} {
			if strings.Contains(strings.ReplaceAll(a, p, ""), bad) {
				t.Errorf("%s herkese açık", p)
			}
		}
	}
	key, _ := os.ReadFile(filepath.Join(dataDir, "device.key"))
	if len(key) == 0 || strings.Contains(string(key), "PRIVATE KEY") {
		t.Error("cihaz anahtarı DPAPI ile korunmuyor")
	}
}

func consoleUser() string { return os.Getenv("USERNAME") }

func checkPolicy(t *testing.T) {
	if s := sh("net.exe", "accounts"); !strings.Contains(strings.Join(strings.Fields(s), " "), "length: 9") {
		t.Errorf("parola uzunluğu uygulanmadı:\n%s", s)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if v, _, _ := k.GetIntegerValue("InactivityTimeoutSecs"); v != 420 {
		t.Errorf("ekran kilidi %d", v)
	}
	_ = k
	sh("net.exe", "accounts", "/minpwlen:0")
	if s := psh("(Get-NetFirewallProfile|?{$_.Enabled -ne $true}|measure).Count"); s != "0" {
		t.Error("güvenlik duvarı kapalı:", s)
	}
}

func wix() string {
	if w := os.Getenv("WIX"); w != "" {
		return filepath.Join(w, "bin")
	}
	m, _ := filepath.Glob(`C:\Program Files (x86)\WiX Toolset v3*\bin`)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1]
}

func testPackage(t *testing.T, name, version string) ([]byte, string) {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "veri.txt"), []byte(version), 0o644)
	src := `<?xml version="1.0" encoding="utf-8"?><Wix xmlns="http://schemas.microsoft.com/wix/2006/wi"><Product Id="*" Name="` + name + `" Language="1033" Version="` + version + `" Manufacturer="LMS Test" UpgradeCode="` + guid(name) + `"><Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine"/><MajorUpgrade DowngradeErrorMessage="x"/><MediaTemplate EmbedCab="yes"/><Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder"><Directory Id="D" Name="` + name + `"><Component Id="C" Guid="*"><File Id="F" Source="` + filepath.Join(d, "veri.txt") + `" KeyPath="yes"/></Component></Directory></Directory></Directory><Feature Id="M" Level="1"><ComponentRef Id="C"/></Feature></Product></Wix>`
	_ = os.WriteFile(filepath.Join(d, "p.wxs"), []byte(src), 0o644)
	for _, c := range [][]string{{"candle.exe", "-nologo", "-out", filepath.Join(d, "p.wixobj"), filepath.Join(d, "p.wxs")}, {"light.exe", "-nologo", "-spdb", "-out", filepath.Join(d, "p.msi"), filepath.Join(d, "p.wixobj")}} {
		if b, err := exec.Command(filepath.Join(wix(), c[0]), c[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("wix: %v %s", err, b)
		}
	}
	return read(t, filepath.Join(d, "p.msi")), fmt.Sprintf(`{"type":"app","name":%q,"fixed_version":%q}`, name, version)
}

func guid(name string) string {
	h := fmt.Sprintf("%-32x", name)
	h = strings.ReplaceAll(h, " ", "0")[:32]
	return strings.ToUpper(h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32])
}

func detName(n string) string { return n }

func installedVersion(name string) string {
	sw, _ := agent.Native().Software(context.Background())
	for _, x := range sw {
		if x.Name == name {
			return x.Version
		}
	}
	return ""
}

func testScript(code int) ([]byte, string) {
	return []byte("\ufeffparam($a,$b)\r\nWrite-Output \"çalıştı: $b\"\r\nexit " + strconv.Itoa(code) + "\r\n"), "betik.ps1"
}

// EXE paketi: parametreyle çalışır, 3010 dönerse başarı ve yeniden başlatma gereği sayılır.
func extraPackages(t *testing.T, id, name string) {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ os.WriteFile(os.Args[1], []byte(\"tamam\"), 0644); os.Exit(3010) }\n"), 0o644)
	c := exec.Command("go", "build", "-o", filepath.Join(d, "k.exe"), filepath.Join(d, "main.go"))
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	out := filepath.Join(os.Getenv("ProgramData"), "lms-exe-sonuc.txt")
	defer os.Remove(out)
	x := mustDone(t, deploy(t, uploadAs(t, read(t, filepath.Join(d, "k.exe")), "kurulum.exe", "Exe "+name, "1", "exe", "{}", "install_args", `"`+strings.ReplaceAll(out, `\`, `/`)+`"`), id, "install"))
	if b, _ := os.ReadFile(out); string(b) != "tamam" {
		t.Errorf("exe çalışmadı: %v", x)
	}
}

// Kurulu ve olmayan bir KB ile yama taraması gerçek Windows Update geçmişine karşı sınanır.
func checkUpdates(t *testing.T, id, osType string) {
	kbs, _, err := agent.Native().Hotfixes(context.Background())
	if err != nil || len(kbs) == 0 {
		t.Fatal("güncelleme geçmişi okunamadı", err)
	}
	t.Log(kbs, agent.Native().OSVersion())
	var have string
	for k := range kbs {
		have = k
	}
	yes := addPatch(t, 5, "", obj{"title": "Kurulu " + have, "cves": []string{}, "detection": obj{"type": "kb", "name": have}})
	no := addPatch(t, 5, "", obj{"title": "Olmayan KB", "cves": []string{}, "detection": obj{"type": "kb", "name": "KB9999999"}})
	admin.ok(t, "POST", "/patch-scans", obj{"target": obj{"type": "device", "ids": []string{id}}})
	wait(t, "eksik KB", 6*time.Minute, func() bool { return admin.list(t, "/patches?limit=200").find("id", no)["missing_count"].(float64) == 1 })
	if n := admin.list(t, "/patches?limit=200").find("id", yes)["missing_count"].(float64); n != 0 {
		t.Error("kurulu KB eksik sayıldı")
	}
	// Windows Update gerçekten sorgulanır; bu KB hiçbir cihaza sunulmaz.
	r := agent.Native().InstallPatch(context.Background(), "", agent.Detection{Type: "kb", Name: "KB9999999"}, nil, "")
	t.Logf("Windows Update: çıkış %d, %s", r.Exit, r.Log)
	if r.Exit != 4 {
		t.Errorf("Windows Update sorgusu çalışmadı: %d %v", r.Exit, r.Err)
	}
	u := agent.Native().UninstallPatch(context.Background(), "", agent.Detection{Type: "kb", Name: "KB9999999"})
	t.Logf("KB kaldırma: çıkış %d, %s", u.Exit, u.Log)
	if u.Exit != 4 {
		t.Errorf("DISM sorgusu çalışmadı: %d %v", u.Exit, u.Err)
	}
}

func suspicious() *exec.Cmd {
	s := "Start-Sleep 20"
	u := make([]byte, 0, len(s)*2)
	for _, c := range []byte(s) {
		u = append(u, c, 0)
	}
	return exec.Command("powershell.exe", "-NoProfile", "-enc", base64.StdEncoding.EncodeToString(u))
}
func victim() *exec.Cmd { return exec.Command("ping.exe", "-n", "600", "127.0.0.1") }

func createUser(t *testing.T, u string) (string, error) {
	pw := "Ilk-Parola-12345"
	_ = exec.Command("net.exe", "user", u, "/delete").Run()
	if b, err := exec.Command("net.exe", "user", u, pw, "/add", "/y").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	t.Cleanup(func() { _ = exec.Command("net.exe", "user", u, "/delete").Run() })
	return pw, nil
}

var logon = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

func canLogin(u, pw string) bool {
	a, _ := windows.UTF16PtrFromString(u)
	d, _ := windows.UTF16PtrFromString(".")
	p, _ := windows.UTF16PtrFromString(pw)
	var h windows.Token
	r, _, _ := logon.Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(p)), 3, 0, uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		h.Close()
	}
	return r != 0
}

func usbStart() uint64 {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\USBSTOR`, registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer k.Close()
	v, _, _ := k.GetIntegerValue("Start")
	return v
}

func checkUSB(t *testing.T, id string) {
	p := admin.ok(t, "POST", "/dlp/policies", obj{"name": "USB " + id[24:], "kind": "usb", "action": "block", "target": obj{"type": "device", "ids": []string{id}}})
	refreshNow(t, id)
	wait(t, "USB depolama sürücüsü kapandı", 2*time.Minute, func() bool { return usbStart() == 4 })
	admin.ok(t, "DELETE", "/dlp/policies/"+str(p["id"]), nil)
	refreshNow(t, id)
	wait(t, "USB depolama yeniden açıldı", 2*time.Minute, func() bool { return usbStart() == 3 })
}

var (
	u32      = windows.NewLazySystemDLL("user32.dll")
	findWin  = u32.NewProc("FindWindowW")
	postMsg  = u32.NewProc("PostMessageW")
	getCur   = u32.NewProc("GetCursorPos")
	metric   = u32.NewProc("GetSystemMetrics")
	dpiAware = u32.NewProc("SetProcessDPIAware")
)

func answerConsent(t *testing.T, yes bool) {
	title, _ := windows.UTF16PtrFromString("Uzaktan destek")
	id := uintptr(7)
	if yes {
		id = 6
	}
	wait(t, "onay penceresi", time.Minute, func() bool {
		h, _, _ := findWin.Call(0, uintptr(unsafe.Pointer(title)))
		if h == 0 {
			return false
		}
		time.Sleep(700 * time.Millisecond)
		shot(t, "onay")
		_, _, _ = postMsg.Call(h, 0x111, id, 0) // WM_COMMAND
		return true
	})
}

// shot, kanıt için sınama anındaki ekranı kaydeder.
func shot(t *testing.T, name string) {
	d := os.Getenv("LMS_SHOTS")
	if d == "" {
		return
	}
	psh(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing;$b=[Windows.Forms.Screen]::PrimaryScreen.Bounds;$i=New-Object Drawing.Bitmap $b.Width,$b.Height;[Drawing.Graphics]::FromImage($i).CopyFromScreen(0,0,0,0,$i.Size);$i.Save('` + filepath.Join(d, name+"-windows.png") + `')`)
}

func beforePermission(*testing.T) bool { return false }
func grantPermission(*testing.T)       {}

func cursor() (float64, float64) {
	_, _, _ = dpiAware.Call()
	var p struct{ X, Y int32 }
	_, _, _ = getCur.Call(uintptr(unsafe.Pointer(&p)))
	w, _, _ := metric.Call(0)
	h, _, _ := metric.Call(1)
	return float64(p.X) / float64(w), float64(p.Y) / float64(h)
}

// typeInWindow, yazı kutulu bir pencere açar; kutuya uzaktan tıklanır, yazılır ve Enter ile kapatılır. Yazılan metni döndürür.
func typeInWindow(t *testing.T, click func(x, y float64), keys func(...string)) string {
	out := filepath.Join(t.TempDir(), "yazilan.txt")
	src := filepath.Join(t.TempDir(), "p.ps1")
	_ = os.WriteFile(src, []byte("\ufeffAdd-Type -AssemblyName System.Windows.Forms,System.Drawing\n$f=New-Object Windows.Forms.Form;$f.Text='LMS yazi';$f.TopMost=$true;$f.StartPosition='CenterScreen';$x=New-Object Windows.Forms.TextBox;$x.Font=New-Object Drawing.Font('Arial',60);$x.Dock='Fill';$f.Width=500;$f.Height=300;$f.Controls.Add($x);$x.Add_KeyDown({if($_.KeyCode -eq 'Return'){[IO.File]::WriteAllText('"+out+"',$x.Text);$f.Close()}});$f.Add_Shown({$f.Activate();$x.Focus();[IO.File]::WriteAllText('"+out+".hazir','1')});[Windows.Forms.Application]::Run($f)\n"), 0o644)
	c := exec.Command("powershell.exe", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-File", src)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill() })
	wait(t, "yazı penceresi", time.Minute, func() bool { _, err := os.Stat(out + ".hazir"); return err == nil })
	time.Sleep(time.Second)
	// Windows 11 sınama makinesi ilk kurulum ekranında açılır; o kapatılınca bekleyen başka sistem pencereleri çıkar.
	// Bunlar her şeyin önünde durup tıklamayı alır. On saniye boyunca yenisi görülmeyene kadar kapatılırlar.
	for i, quiet := 0, 0; quiet < 5 && i < 45; i++ {
		quiet++
		if o := psh(`Get-Process WWAHost,PickerHost,SnippingTool,mspaint -EA 0|%{$_.ProcessName;Stop-Process -Force -Id $_.Id};exit 0`); o != "" {
			t.Log("kapatılan sistem penceresi:", strings.Fields(o))
			quiet = 0
		}
		time.Sleep(2 * time.Second)
	}
	keys("Escape") // ilk kurulum ekranı kapanınca Başlat menüsü açık kalıyor; tıklama oradaki bir uygulamayı açıyordu
	time.Sleep(2 * time.Second)
	click(0.5, 0.42) // pencere ekranın ortasındadır
	time.Sleep(500 * time.Millisecond)
	helper, _ := strconv.Atoi(psh(`(Get-CimInstance Win32_Process -Filter "Name='lms-agent.exe'"|?{$_.CommandLine -match 'capture-helper'}|select -First 1).ProcessId`))
	hi, wi := integrity(helper), integrity(c.Process.Pid)
	t.Logf("bütünlük düzeyi: yardımcı 0x%x, pencere 0x%x", hi, wi)
	if hi < wi {
		t.Error("yakalama yardımcısı yönetici penceresini denetleyemez")
	}
	t.Log("UAC:", psh(`(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA`), "pencere:", windowInfo(c.Process.Pid))
	keys("A", "ş", "1", "x", "Backspace", "Enter")
	time.Sleep(time.Second)
	if _, err := os.Stat(out); err != nil {
		t.Log("yazdıktan sonra:", windowInfo(c.Process.Pid))
	}
	wait(t, "yazılan metin", 30*time.Second, func() bool { _, err := os.Stat(out); return err == nil })
	time.Sleep(200 * time.Millisecond)
	return string(read(t, out))
}

// integrity, sürecin bütünlük düzeyidir: 0x2000 orta, 0x3000 yüksek (yönetici), 0x4000 sistem.
func integrity(pid int) uint32 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return 0
	}
	defer tok.Close()
	b := make([]uint64, 16)
	var n uint32
	if windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&b[0])), 128, &n) != nil {
		return 0
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid
	return sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
}

// windowInfo, önde duran süreci, tıklanan noktadaki pencereyi ve görünen pencereleri önden arkaya döndürür.
func windowInfo(pid int) string {
	return psh(`Add-Type 'using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;public class W{
public delegate bool P(IntPtr h,IntPtr l);public struct R{public int a,b,c,d;}public struct Q{public int x,y;}
[DllImport("user32.dll")]public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")]public static extern IntPtr WindowFromPoint(Q p);
[DllImport("user32.dll")]public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
[DllImport("user32.dll")]public static extern bool GetWindowRect(IntPtr h,out R r);
[DllImport("user32.dll")]public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")]public static extern int GetWindowLong(IntPtr h,int i);
[DllImport("user32.dll")]public static extern int GetClassName(IntPtr h,StringBuilder s,int n);
[DllImport("user32.dll")]public static extern bool EnumWindows(P p,IntPtr l);
[DllImport("dwmapi.dll")]public static extern int DwmGetWindowAttribute(IntPtr h,int a,out int v,int n);
public static string D(IntPtr h){uint p;GetWindowThreadProcessId(h,out p);R r;GetWindowRect(h,out r);var c=new StringBuilder(99);GetClassName(h,c,99);int k;DwmGetWindowAttribute(h,14,out k,4);string n="?";try{n=System.Diagnostics.Process.GetProcessById((int)p).ProcessName;}catch{}return n+" "+p+" "+c+" "+r.a+","+r.b+","+r.c+","+r.d+" ex=0x"+GetWindowLong(h,-20).ToString("x")+" gizli="+k;}
public static string L(){var l=new List<string>();l.Add("önde: "+D(GetForegroundWindow()));Q q;q.x=GetSystem(0)/2;q.y=GetSystem(1)*42/100;l.Add("noktada: "+D(WindowFromPoint(q)));EnumWindows((h,x)=>{if(IsWindowVisible(h)&&l.Count<14)l.Add("  "+D(h));return true;},IntPtr.Zero);return string.Join("\n",l);}
[DllImport("user32.dll",EntryPoint="GetSystemMetrics")]public static extern int GetSystem(int i);}';[W]::L();'beklenen ` + strconv.Itoa(pid) + `'`)
}

func helperRunning() bool {
	return psh("(Get-CimInstance Win32_Process -Filter \"Name='lms-agent.exe'\"|?{$_.CommandLine -match 'capture-helper'}|measure).Count") != "0"
}

var _ = runtime.GOOS
