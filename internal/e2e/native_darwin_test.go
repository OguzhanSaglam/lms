package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kurum/lms/internal/agent"
)

const (
	pkgExt, pkgType = ".pkg", "pkg"
	dataDir         = "/Library/Application Support/LMS"
	binPath         = "/usr/local/bin/lms-agent"
	launchd         = "system/local.kurum.lms-agent"
)

func installNative(t *testing.T, server, code, ca string) {
	b, _ := json.Marshal(map[string]string{"server": server, "code": code, "ca": string(read(t, ca))})
	_ = os.MkdirAll(dataDir, 0o700)
	if err := os.WriteFile(filepath.Join(dataDir, "setup.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command("installer", "-verboseR", "-pkg", os.Getenv("LMS_AGENT_PKG"), "-target", "/").CombinedOutput(); err != nil {
		t.Fatalf("PKG: %v %s\n%s", err, b, sh("tail", "-40", "/var/log/install.log"))
	}
	if _, err := os.Stat(filepath.Join(dataDir, "setup.json")); err == nil {
		t.Error("kayıt kodu diskte bırakıldı")
	}
}

func uninstallNative(t *testing.T) {
	if _, err := os.Stat(binPath); err != nil {
		return
	}
	if b, err := exec.Command(binPath, "uninstall").CombinedOutput(); err != nil {
		t.Errorf("kaldırma: %v %s", err, b)
	}
}

func servicePID() int {
	for _, l := range strings.Split(sh("launchctl", "print", launchd), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "pid = "); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return 0
}

func listening(pid int) string {
	b, _ := exec.Command("lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-iTCP", "-sTCP:LISTEN", "-t").Output()
	return strings.TrimSpace(string(b))
}

func checkDataDir(t *testing.T) {
	s, err := os.Stat(dataDir)
	if err != nil || s.Mode().Perm() != 0o700 {
		t.Errorf("veri klasörü izni: %v %v", s.Mode(), err)
	}
	if b, err := exec.Command("sudo", "-u", consoleUser(), "cat", filepath.Join(dataDir, "device.key")).CombinedOutput(); err == nil {
		t.Errorf("sıradan kullanıcı cihaz anahtarını okudu: %d bayt", len(b))
	}
}

func consoleUser() string { return sh("stat", "-f", "%Su", "/dev/console") }

func checkPolicy(t *testing.T) {
	if s := sh("pwpolicy", "-getglobalpolicy"); !strings.Contains(s, "minChars=9") {
		t.Errorf("parola uzunluğu: %s", s)
	}
	_ = exec.Command("pwpolicy", "-setglobalpolicy", "minChars=1").Run()
	if s := sh("sudo", "-u", consoleUser(), "defaults", "-currentHost", "read", "com.apple.screensaver", "idleTime"); s != "420" {
		t.Errorf("ekran kilidi: %s", s)
	}
	if s := sh("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"); !strings.Contains(s, "enabled") {
		t.Errorf("güvenlik duvarı: %s", s)
	}
}

func detName(n string) string { return "com.lmstest." + n }

func testPackage(t *testing.T, name, version string) ([]byte, string) {
	d := t.TempDir()
	app := filepath.Join(d, "root", "Applications", name+".app", "Contents")
	_ = os.MkdirAll(filepath.Join(app, "MacOS"), 0o755)
	_ = os.WriteFile(filepath.Join(app, "MacOS", name), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(filepath.Join(app, "Info.plist"), []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>`+detName(name)+`</string><key>CFBundleExecutable</key><string>`+name+`</string><key>CFBundleShortVersionString</key><string>`+version+`</string></dict></plist>`), 0o644)
	out := filepath.Join(d, "p.pkg")
	if b, err := exec.Command("pkgbuild", "--root", filepath.Join(d, "root"), "--identifier", detName(name), "--version", version, "--install-location", "/", out).CombinedOutput(); err != nil {
		t.Fatalf("pkgbuild: %v %s", err, b)
	}
	return read(t, out), fmt.Sprintf(`{"type":"app","name":%q,"fixed_version":%q}`, detName(name), version)
}

func installedVersion(name string) string {
	sw, _ := agent.Native().Software(context.Background())
	for _, x := range sw {
		if x.Name == detName(name) {
			if _, err := os.Stat("/Applications/" + name + ".app/Contents/Info.plist"); err != nil {
				return "kayıt var, dosya yok"
			}
			return x.Version
		}
	}
	if _, err := os.Stat("/Applications/" + name + ".app"); err == nil {
		return "kayıt yok, dosya var"
	}
	return ""
}

func testScript(code int) ([]byte, string) {
	return []byte("#!/bin/sh\necho \"çalıştı: $2\"\nexit " + strconv.Itoa(code) + "\n"), "betik.sh"
}

func extraPackages(t *testing.T, id, name string) {}

func checkUpdates(t *testing.T, id, osType string) {
	v := agent.Native().OSVersion()
	yes := addPatch(t, 5, "", obj{"title": "Kurulu macOS", "os_type": osType, "cves": []string{}, "detection": obj{"type": "macos", "name": "macOS", "fixed_version": v}})
	no := addPatch(t, 5, "", obj{"title": "Yeni macOS", "os_type": osType, "cves": []string{}, "detection": obj{"type": "macos", "name": "macOS", "fixed_version": "99.1"}})
	admin.ok(t, "POST", "/patch-scans", obj{"target": obj{"type": "device", "ids": []string{id}}})
	wait(t, "eksik sürüm", 4*time.Minute, func() bool { return admin.list(t, "/patches?limit=200").find("id", no)["missing_count"].(float64) == 1 })
	if n := admin.list(t, "/patches?limit=200").find("id", yes)["missing_count"].(float64); n != 0 {
		t.Error("kurulu sürüm eksik sayıldı")
	}
	r := agent.Native().InstallPatch(context.Background(), "", agent.Detection{Type: "macos", FixedVersion: "99.1"}, nil, "") // Apple gerçekten sorgulanır
	t.Log("softwareupdate:", r.Exit, r.Err)
	if r.Exit != 4 {
		t.Errorf("softwareupdate sorgusu: %d %v", r.Exit, r.Err)
	}
	if b := sh("softwareupdate", "--list"); strings.Contains(b, "* Label: Safari") { // küçük ve yeniden başlatma istemeyen gerçek bir Apple güncellemesi
		i := strings.Index(b, "* Label: Safari")
		_, rest, _ := strings.Cut(b[i:], "Version: ")
		ver, _, _ := strings.Cut(rest, ",")
		r := agent.Native().InstallPatch(context.Background(), "", agent.Detection{Type: "macos", Name: "Safari", FixedVersion: ver}, nil, "")
		t.Logf("Safari %s: çıkış %d %v\n%s", ver, r.Exit, r.Err, r.Log)
		if r.Err != nil {
			t.Error("Apple güncellemesi kurulamadı\n", b)
		}
	}
}

func suspicious() *exec.Cmd {
	return exec.Command("/bin/sh", "-c", "sleep 15; true 'security dump-keychain -d'")
}
func victim() *exec.Cmd { return exec.Command("sleep", "600") }

func createUser(t *testing.T, u string) (string, error) {
	pw := "Ilk-Parola-12345"
	_ = exec.Command("sysadminctl", "-deleteUser", u).Run()
	if b, err := exec.Command("sysadminctl", "-addUser", u, "-password", pw, "-admin").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	t.Cleanup(func() { _ = exec.Command("sysadminctl", "-deleteUser", u).Run() })
	return pw, nil
}

func canLogin(u, pw string) bool { return exec.Command("dscl", ".", "-authonly", u, pw).Run() == nil }

// checkUSB: sanal makineye USB bellek takılamaz; politika akışı burada, birimi bulup çıkarma ise
// internal/agent/darwin_test.go içinde gerçek bir harici disk görüntüsüyle sınanır.
func checkUSB(t *testing.T, id string) {
	admin.ok(t, "POST", "/dlp/policies", obj{"name": "USB " + id[24:], "kind": "usb", "action": "block", "target": obj{"type": "device", "ids": []string{id}}})
	refreshNow(t, id)
	wait(t, "politika uygulandı", 2*time.Minute, func() bool {
		return strings.Contains(fmt.Sprint(admin.ok(t, "GET", "/devices/"+id, nil)["policies"]), "USB "+id[24:]) && !strings.Contains(fmt.Sprint(admin.ok(t, "GET", "/devices/"+id, nil)["policies"]), "pending")
	})
}

func osa(script string) string {
	uid := sh("id", "-u", consoleUser())
	return sh("launchctl", "asuser", uid, "sudo", "-u", consoleUser(), "osascript", "-e", script)
}

// findButton pencereleri tek tek gezer: aynı anda penceresiz osascript süreçleri de bulunur.
func findButton(name string, click bool) string {
	act := ""
	if click {
		act = "click button \"" + name + "\" of w"
	}
	return `set seen to ""
tell application "System Events"
repeat with p in (every process whose name is "osascript")
try
repeat with w in (every window of p)
set seen to seen & (name of every button of w as text) & ";"
if exists button "` + name + `" of w then
` + act + `
return "true"
end if
end repeat
end try
end repeat
end tell
return "pencereler: " & seen`
}

func answerConsent(t *testing.T, yes bool) {
	b := "Reddet"
	if yes {
		b = "İzin ver"
	}
	last := ""
	defer func() { t.Log("onay:", last) }()
	wait(t, "onay penceresi", time.Minute, func() bool {
		if last = osa(findButton(b, false)); last != "true" {
			return false
		}
		time.Sleep(500 * time.Millisecond)
		last = osa(findButton(b, true))
		return last == "true"
	})
}

const tcc = "/Library/Application Support/com.apple.TCC/TCC.db"

func beforePermission(t *testing.T) bool { return true }

// grantPermission, kullanıcının Sistem Ayarları'nda verdiği izni sınama makinesinde (SIP kapalı) kaydeder.
func grantPermission(t *testing.T) {
	for _, s := range []string{"kTCCServiceScreenCapture", "kTCCServiceAccessibility", "kTCCServicePostEvent"} {
		if o := sh("sqlite3", tcc, "INSERT OR REPLACE INTO access(service,client,client_type,auth_value,auth_reason,auth_version,flags) VALUES('"+s+"','"+binPath+"',1,2,4,1,0)"); o != "" {
			t.Log(o)
		}
	}
	_ = exec.Command("killall", "tccd").Run()
	_ = exec.Command("killall", "UserNotificationCenter", "universalAccessAuthWarn").Run()
	time.Sleep(2 * time.Second)
}

func cursor() (float64, float64) {
	o := osa(`use framework "AppKit"
set p to current application's NSEvent's mouseLocation()
set f to (current application's NSScreen's mainScreen())'s frame()
return ((x of p) / (item 1 of item 2 of f) as text) & " " & ((y of p) / (item 2 of item 2 of f) as text)`)
	f := strings.Fields(strings.ReplaceAll(o, ",", "."))
	if len(f) != 2 {
		return -1, -1
	}
	x, _ := strconv.ParseFloat(f[0], 64)
	y, _ := strconv.ParseFloat(f[1], 64)
	return x, 1 - y
}

// typeInWindow, kullanıcının oturumunda yazı kutulu bir pencere açar. Kutuya uzaktan tıklanır, yazılır ve pencere
// uzaktan OK düğmesine tıklanarak kapatılır; böylece metin ancak hem fare hem klavye çalışıyorsa döner.
func typeInWindow(t *testing.T, click func(x, y float64), keys func(...string)) string {
	got := make(chan string, 1)
	go func() {
		got <- osa(`text returned of (display dialog "LMS yazı sınaması" default answer "" buttons {"Iptal", "OK"} default button "OK" giving up after 60)`)
	}()
	in := func(body string) string { // body içinde p süreç, w penceredir
		return osa(`tell application "System Events"
repeat with p in (every process whose name is "osascript")
try
repeat with w in (every window of p)
if exists text field 1 of w then
` + body + `
end if
end repeat
end try
end repeat
return "pencere yok"
end tell`)
	}
	var sw, sh float64
	size := osa(`use framework "AppKit"
set f to (current application's NSScreen's mainScreen())'s frame()
return ((item 1 of item 2 of f) as integer as text) & " " & ((item 2 of item 2 of f) as integer as text)`)
	if n, _ := fmt.Sscan(size, &sw, &sh); n != 2 {
		t.Fatal("ekran boyutu:", size)
	}
	center := func(el string) (float64, float64) {
		var x, y, w, h float64
		wait(t, el, 30*time.Second, func() bool {
			n, _ := fmt.Sscan(in(`set {a, b} to position of `+el+` of w
set {c, d} to size of `+el+` of w
return (a as text) & " " & b & " " & c & " " & d`), &x, &y, &w, &h)
			return n == 4
		})
		return (x + w/2) / sw, (y + h/2) / sh
	}
	state := func() string {
		return in(`return "[" & (value of text field 1 of w) & "] odak: " & (focused of text field 1 of w) & " ön: " & (name of first process whose frontmost is true)`)
	}
	tx, ty := center("text field 1")
	ox, oy := center(`button "OK"`)
	closePrompts(t)
	click(tx, ty)
	time.Sleep(time.Second)
	t.Log("tıklamadan sonra:", state())
	keys("A", "ş", "1", "x", "Backspace")
	time.Sleep(time.Second)
	t.Log("yazdıktan sonra:", state())
	closePrompts(t)
	click(ox, oy)
	select {
	case s := <-got:
		return s
	case <-time.After(10 * time.Second):
		t.Log("ekrandaki pencereler:\n" + windowList())
		return "(tıklama pencereyi kapatmadı)"
	}
}

// closePrompts, macOS'un izin pencerelerini (UserNotificationCenter) kaydedip kapatır: sınama penceresinin üstünü örterler.
// Pencereler görüntü alınmaya başladıktan birkaç saniye sonra da çıkabilir; üç saniye boyunca yenisi görülmeyene kadar beklenir.
func closePrompts(t *testing.T) {
	for i, quiet := 0, 0; quiet < 3 && i < 20; i++ {
		s := osa(`set o to ""
tell application "System Events"
repeat with p in (every process whose name is "UserNotificationCenter")
repeat with w in (every window of p)
try
set o to o & "- " & (value of every static text of w as text) & linefeed
end try
end repeat
end repeat
end tell
return o`)
		if quiet++; s != "" {
			t.Log("macOS izin penceresi:\n" + s)
			_ = exec.Command("killall", "UserNotificationCenter").Run()
			quiet = 0
		}
		time.Sleep(time.Second)
	}
}

// windowList, ekrandaki pencereleri önden arkaya sıralar: sahibi, katmanı, yeri.
func windowList() string {
	return sh("launchctl", "asuser", sh("id", "-u", consoleUser()), "sudo", "-u", consoleUser(), "osascript", "-l", "JavaScript", "-e", `ObjC.import('CoreGraphics');ObjC.import('Foundation');
ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo(1,0))).map(w=>[w.kCGWindowOwnerName,w.kCGWindowLayer,JSON.stringify(w.kCGWindowBounds),w.kCGWindowAlpha].join(' ')).join('\n')`)
}

func helperRunning() bool {
	return exec.Command("pgrep", "-f", "lms-agent capture-helper").Run() == nil
}
