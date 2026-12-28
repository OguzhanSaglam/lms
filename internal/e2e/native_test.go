//go:build windows || darwin

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"image/jpeg"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/agent"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/setup"
)

// Gerçek Windows ve macOS'ta sınama: agent kurulum paketiyle (MSI/PKG) kurulur, işletim sisteminin servisi olarak
// çalışır ve bütün işlevleri gerçek etkisiyle denetlenir. Makinenin ayarlarını değiştirdiği için yalnızca
// LMS_NATIVE=1 verilmişse, atılabilir bir makinede çalıştırılır.

func wait(t testing.TB, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !f(); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("zaman aşımı: %s", what)
		}
	}
}

func sh(name string, args ...string) string {
	b, err := exec.Command(name, args...).CombinedOutput()
	s := strings.TrimSpace(string(b))
	if err != nil {
		s += " [" + err.Error() + "]"
	}
	return s
}

func uploadAs(t testing.TB, b []byte, file, name, version, typ, det string, extra ...string) obj {
	t.Helper()
	return admin.ok(t, "POST", "/packages", form(b, file, append([]string{"name", name, "version", version, "type", typ, "detection_rule", det}, extra...)...))
}

func done(t testing.TB, dep obj) obj {
	t.Helper()
	wait(t, "görev bitti", 6*time.Minute, func() bool { s := target(t, dep)["state"]; return s == "done" || s == "failed" })
	return target(t, dep)
}

func mustDone(t testing.TB, dep obj) obj {
	t.Helper()
	x := done(t, dep)
	if x["state"] != "done" {
		t.Fatalf("görev başarısız: %v", x)
	}
	return x
}

func read(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNativeAgent(t *testing.T) {
	if os.Getenv("LMS_NATIVE") == "" {
		t.Skip("LMS_NATIVE=1 değil")
	}
	s := site(t, "Yerel")
	osType := map[string]string{"windows": "windows", "darwin": "macos"}[runtime.GOOS]
	ca := filepath.Join(st.Dir, "secrets", "ca.pem")
	installNative(t, st.Gateway, enrollCode(t, s, 1), ca)
	t.Cleanup(func() {
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dataDir, "agent.log"))
			t.Logf("agent günlüğü:\n%s", b[max(0, len(b)-12000):])
		}
		uninstallNative(t)
	})
	ident, _, err := agent.LoadIdentity(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	id := ident.DeviceID
	if ident.UpdateKey == "" {
		t.Fatal("güncelleme anahtarı kayıtta gelmedi")
	}
	for _, x := range []string{"software", "patch", "pam", "remote", "edr", "dlp"} {
		known(t, x, id)
	}
	dev := func() obj { return admin.ok(t, "GET", "/devices/"+id, nil) }
	step := func(name string, f func(t *testing.T)) {
		if code, r := admin.do("POST", "/auth/refresh", obj{}); code == 200 { // erişim anahtarı 10 dakika geçerli, sınama daha uzun sürer
			admin.token = str(r["access_token"])
		} else {
			t.Fatal("oturum yenilenemedi", code, r)
		}
		if !t.Run(name, f) {
			b, _ := os.ReadFile(filepath.Join(dataDir, "agent.log"))
			t.Logf("%s: agent günlüğü:\n%s", name, b[max(0, len(b)-5000):])
		}
	}

	step("servis", func(t *testing.T) {
		wait(t, "servis çalışıyor", time.Minute, func() bool { return servicePID() > 0 })
		checkDataDir(t)
		old := servicePID()
		p, _ := os.FindProcess(old)
		_ = p.Kill()
		wait(t, "servis kendini yeniden başlattı", 2*time.Minute, func() bool { n := servicePID(); return n > 0 && n != old })
		if l := listening(servicePID()); l != "" {
			t.Fatalf("agent port dinliyor: %s", l)
		}
	})

	step("envanter", func(t *testing.T) {
		wait(t, "yazılım envanteri", 4*time.Minute, func() bool { return len(admin.list(t, "/devices/"+id+"/software?limit=500")) > 5 })
		x := dev()
		t.Logf("cihaz: %v", x)
		if x["os_type"] != osType || str(x["os_version"]) == "" || x["agent_version"] != "1.0.0" {
			t.Fatal("kimlik bilgisi eksik")
		}
		inv := fmt.Sprint(admin.ok(t, "GET", "/devices/"+id, nil))
		if !strings.Contains(inv, consoleUser()) {
			t.Fatalf("oturumdaki kullanıcı (%s) envanterde yok", consoleUser())
		}
		hw, osi, nw := agent.Native().Facts()
		t.Log(hw, osi, nw, agent.Native().Serial())
		for _, k := range []string{"manufacturer", "model", "cpu_model", "memory_bytes", "disk_total_bytes", "disk_free_bytes"} {
			if v := hw[k]; v == nil || fmt.Sprint(v) == "" || fmt.Sprint(v) == "0" {
				t.Errorf("donanım bilgisi boş: %s", k)
			}
		}
		h := agent.Native().Health(context.Background())
		t.Log("deneyim:", h)
		if h["cpu_percent"] == nil || h["memory_percent"] == nil || h["crash_count"] == nil {
			t.Error("deneyim ölçümü eksik")
		}
	})

	step("politika", func(t *testing.T) {
		file := filepath.Join(filepath.Dir(dataDir), "lms-politika.txt")
		t.Cleanup(func() { _ = os.Remove(file) })
		for _, p := range []obj{
			{"name": "Güvenlik " + platform.NewID(), "type": "security", "definition": obj{"settings": obj{"firewall": true, "password_min_length": 9, "screen_lock_minutes": 7, "disk_encryption": true}}},
			{"name": "Dosya " + platform.NewID(), "type": "config", "definition": obj{"settings": obj{"files": []obj{{"path": file, "content": "Merhaba şğı\n"}}}}},
		} {
			x := admin.ok(t, "POST", "/policies", p)
			admin.ok(t, "POST", "/policies/"+str(x["id"])+"/assign", obj{"target": obj{"type": "device", "ids": []string{id}}})
		}
		refreshNow(t, id)
		wait(t, "ayar dosyası", 3*time.Minute, func() bool { b, _ := os.ReadFile(file); return string(b) == "Merhaba şğı\n" })
		wait(t, "uygunluk sonucu", 3*time.Minute, func() bool { return dev()["compliance_state"] == "non_compliant" }) // sanal makinenin diski şifreli değil
		checkPolicy(t)
	})

	step("yazılım", func(t *testing.T) {
		name := "LMSTest" + platform.NewID()[28:]
		p1, det1 := testPackage(t, name, "1.0.0")
		pk := uploadAs(t, p1, name+pkgExt, name, "1.0.0", pkgType, det1)
		mustDone(t, deploy(t, pk, id, "install"))
		if v := installedVersion(name); v != "1.0.0" {
			t.Fatalf("kurulu sürüm: %q", v)
		}
		wait(t, "envanterde", 2*time.Minute, func() bool { return len(admin.list(t, "/devices/"+id+"/software?search="+name)) == 1 })
		// Aynı yazılımın yeni sürümü yama kataloğundan gelir.
		p2, det2 := testPackage(t, name, "2.0.0")
		pk2 := uploadAs(t, p2, name+pkgExt, name, "2.0.0", pkgType, det2)
		pa := addPatch(t, 7, "", obj{"title": name + " 2.0", "os_type": osType, "cves": []string{}, "detection": obj{"type": "app", "name": detName(name), "fixed_version": "2.0.0"}, "install": obj{"package_type": pkgType}, "download_url": "https://yama.kurum.local/" + name + pkgExt, "sha256": pk2["content_hash"]})
		// Aynı içerik paket deposunda zaten var; yama kaydı onu kullanır.
		if _, err := st.Apps["patch"].DB.Exec(context.Background(), "UPDATE patch_catalog SET content_state='ready' WHERE id=$1", pa); err != nil {
			t.Fatal(err)
		}
		admin.ok(t, "POST", "/patch-scans", obj{"target": obj{"type": "device", "ids": []string{id}}})
		wait(t, "eksik yama bulundu", 4*time.Minute, func() bool { return admin.list(t, "/patches?limit=200").find("id", pa)["missing_count"].(float64) == 1 })
		admin.ok(t, "POST", "/patch-deployments", obj{"name": "Yama " + name, "patch_ids": []string{pa}, "target": obj{"type": "device", "ids": []string{id}}, "reboot_policy": "never"})
		wait(t, "yama kuruldu", 5*time.Minute, func() bool { return installedVersion(name) == "2.0.0" })
		wait(t, "yama eksik değil", 3*time.Minute, func() bool { return admin.list(t, "/patches?limit=200").find("id", pa)["missing_count"].(float64) == 0 })
		if v := installedVersion(name); v != "2.0.0" {
			t.Fatalf("yükseltme sonrası sürüm: %q", v)
		}
		mustDone(t, deploy(t, pk2, id, "uninstall"))
		if v := installedVersion(name); v != "" {
			t.Fatalf("kaldırılmadı: %q", v)
		}
		// Betik ve (Windows'ta) exe; Türkçe karakterli çıktı günlüğe bozulmadan gelmeli.
		b, file := testScript(0)
		x := mustDone(t, deploy(t, uploadAs(t, b, file, "Betik "+name, "1", "script", "{}", "install_args", "bir 'iki üç'"), id, "install"))
		if !strings.Contains(str(x["log"]), "çalıştı: iki üç") {
			t.Errorf("betik günlüğü: %q", x["log"])
		}
		b, file = testScript(7)
		x = done(t, deploy(t, uploadAs(t, b, file, "Bozuk betik "+name, "1", "script", "{}"), id, "install"))
		if x["state"] != "failed" || x["exit_code"] != float64(7) {
			t.Errorf("başarısız betik: %v", x)
		}
		extraPackages(t, id, name)
	})

	step("güncellemeler", func(t *testing.T) { checkUpdates(t, id, osType) })

	step("tehdit ve süreç sonlandırma", func(t *testing.T) {
		c := suspicious()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = c.Wait() }()
		var th obj
		wait(t, "tehdit", 2*time.Minute, func() bool {
			l := admin.list(t, "/edr/threats?device_id="+id)
			if len(l) > 0 {
				th = l[0]
			}
			return th != nil
		})
		t.Logf("tehdit: %v", th)
		v := victim()
		if err := v.Start(); err != nil {
			t.Fatal(err)
		}
		gone := make(chan struct{})
		go func() { _ = v.Wait(); close(gone) }()
		admin.ok(t, "POST", "/edr/containment", obj{"device_id": id, "threat_id": th["id"], "action": "kill_process", "pid": v.Process.Pid, "reason": "Sınama"})
		select {
		case <-gone:
		case <-time.After(2 * time.Minute):
			t.Fatal("süreç sonlandırılmadı")
		}
	})

	step("yerel yönetici parolası", func(t *testing.T) {
		const u = "lmstestadm"
		first, _ := createUser(t, u)
		vault := admin.list(t, "/pam/vaults")[0]["id"]
		sec := admin.ok(t, "POST", "/pam/secrets", obj{"vault_id": vault, "name": "yerel-" + id, "username": u, "value": first, "device_id": id})
		admin.ok(t, "POST", "/pam/secrets/"+str(sec["id"])+"/rotate", obj{})
		wait(t, "parola değişti", 3*time.Minute, func() bool {
			return admin.list(t, "/pam/secrets?limit=500").find("id", sec["id"])["version"].(float64) == 2
		})
		req := user(t, "technician", "global", nil)
		ses := req.ok(t, "POST", "/pam/sessions", obj{"secret_id": sec["id"], "reason": "Sınama"})
		admin.ok(t, "POST", "/pam/sessions/"+str(ses["id"])+"/approve", obj{})
		pw := str(req.ok(t, "POST", "/pam/sessions/"+str(ses["id"])+"/reveal", obj{})["value"])
		if canLogin(u, first) || !canLogin(u, pw) {
			t.Fatal("kasadaki parola cihazdakiyle aynı değil")
		}
	})

	step("USB engeli", func(t *testing.T) { checkUSB(t, id) })

	step("uzak ekran", func(t *testing.T) { remoteScreen(t, id) })

	step("ağ yalıtımı", func(t *testing.T) {
		out := func() bool {
			c, err := net.DialTimeout("tcp", "1.1.1.1:443", 4*time.Second)
			if err == nil {
				c.Close()
			}
			return err == nil
		}
		if !out() {
			t.Skip("makinenin dışarı bağlantısı yok")
		}
		admin.ok(t, "POST", "/edr/containment", obj{"device_id": id, "action": "isolate", "reason": "Sınama"})
		defer agent.Native().Isolate(context.Background(), false, nil) // sınama yarıda kalsa da makine açılsın
		wait(t, "dışarı kapandı", 2*time.Minute, func() bool { return !out() })
		admin.ok(t, "POST", "/edr/containment", obj{"device_id": id, "action": "unisolate", "reason": "Sınama bitti"}) // yalıtılmış cihaz sunucudan komut almayı sürdürür
		wait(t, "yeniden açıldı", 3*time.Minute, out)
	})

	step("kendini güncelleme", func(t *testing.T) {
		file := buildAgent(t, "1.0.1")
		plat := runtime.GOOS + "/" + runtime.GOARCH
		sig, err := setup.SignAgent(filepath.Join(st.Dir, "secrets", "update-key.pem"), file, "1.0.1", plat)
		if err != nil {
			t.Fatal(err)
		}
		pk := admin.ok(t, "POST", "/packages", form(read(t, file), "lms-agent", "name", "LMS Agent "+plat, "version", "1.0.1", "type", "agent", "platform", plat, "signature", sig))
		mustDone(t, deploy(t, pk, id, "install"))
		wait(t, "yeni sürüm", 2*time.Minute, func() bool { return dev()["agent_version"] == "1.0.1" })
	})

	step("kayıttan çıkma", func(t *testing.T) {
		admin.ok(t, "POST", "/devices/"+id+"/retire", nil)
		wait(t, "anahtarın silinmesi", 3*time.Minute, func() bool { _, err := os.Stat(filepath.Join(dataDir, "device.key")); return err != nil })
	})
	uninstallNative(t)
	if _, err := os.Stat(dataDir); err == nil {
		t.Error("veri klasörü kaldırılmadı")
	}
	wait(t, "program dosyası silindi", time.Minute, func() bool { _, err := os.Stat(binPath); return err != nil })
}

func refreshNow(t testing.TB, id string) { admin.ok(t, "POST", "/devices/"+id+"/refresh", obj{}) }

func remoteScreen(t *testing.T, id string) {
	var sid string
	open := func() *websocket.Conn {
		wait(t, "oturum açılabilir", time.Minute, func() bool {
			code, r := admin.do("POST", "/remote/sessions", obj{"device_id": id, "reason": "Ekran sınaması"})
			sid = str(r["id"])
			return code == 201
		})
		ws := dialWS(t, http.DefaultClient, st.API+"/api/v1/remote/sessions/"+sid+"/ws")
		send(t, ws, obj{"token": admin.token})
		return ws
	}
	state := func() string { return str(admin.ok(t, "GET", "/remote/sessions/"+sid, nil)["state"]) }
	ws := open()
	answerConsent(t, false)
	wait(t, "kullanıcı reddi", time.Minute, func() bool { return state() == "denied" })
	ws.CloseNow()
	if beforePermission(t) { // macOS: ekran izni verilmeden önce uzman ne yapılacağını görmeli
		ws = open()
		answerConsent(t, true)
		m := readJSON(t, ws, func(o obj) bool { return o["type"] == "chat" })
		t.Logf("izin yokken: %v", m["text"])
		if !strings.Contains(str(m["text"]), "Gizlilik") {
			t.Fatal("izin açıklaması gelmedi")
		}
		ws.CloseNow()
		admin.do("DELETE", "/remote/sessions/"+sid, nil)
		grantPermission(t)
	}
	ws = open()
	defer ws.CloseNow()
	answerConsent(t, true)
	frame := func() (int, int, []byte) {
		f := readJSON(t, ws, func(o obj) bool {
			if o["type"] == "chat" {
				t.Log("cihazdan:", o["text"])
			}
			return o["binary"] != nil
		})
		raw := []byte(str(f["binary"]))
		raw = raw[bytes.Index(raw, []byte{0xff, 0xd8}):]
		img, err := jpeg.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return img.Bounds().Dx(), img.Bounds().Dy(), raw
	}
	w, h, raw := frame()
	t.Logf("ekran: %dx%d, %d bayt", w, h, len(raw))
	if d := os.Getenv("LMS_SHOTS"); d != "" {
		_ = os.WriteFile(filepath.Join(d, "uzak-ekran-"+runtime.GOOS+".jpg"), raw, 0o644)
	}
	if w < 640 || h < 400 || len(raw) < 5000 {
		t.Fatal("ekran görüntüsü boş")
	}
	go func() { // tarayıcı gibi kareleri okumayı sürdürür; okumayan izleyicinin oturumunu sunucu 10 saniyede kapatır
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	for _, p := range [][2]float64{{0.25, 0.5}, {0.5, 0.25}} {
		send(t, ws, obj{"type": "mouse", "action": "move", "x": p[0], "y": p[1]})
		wait(t, "fare", 20*time.Second, func() bool { x, y := cursor(); return near(x, p[0]) && near(y, p[1]) })
	}
	click := func(x, y float64) {
		for _, a := range []string{"move", "down", "up"} {
			send(t, ws, obj{"type": "mouse", "action": a, "button": 0, "x": x, "y": y})
			time.Sleep(200 * time.Millisecond)
		}
	}
	keys := func(ks ...string) {
		for _, k := range ks {
			send(t, ws, obj{"type": "key", "key": k})
			time.Sleep(150 * time.Millisecond)
		}
	}
	if s := typeInWindow(t, click, keys); s != "Aş1" { // pencereye uzaktan tıklanır, yazılır, kapatılır
		t.Errorf("klavyeden gelen: %q", s)
	}
	admin.ok(t, "DELETE", "/remote/sessions/"+sid, nil)
	wait(t, "yakalama süreci kapandı", 30*time.Second, func() bool { return !helperRunning() })
}

func near(a, b float64) bool { return a > b-0.02 && a < b+0.02 }
