package e2e

import (
	"bytes"
	"context"
	"fmt"
	"image/jpeg"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/agent"
	"github.com/kurum/lms/internal/node"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/setup"
)

var builds sync.Map

// buildAgent, gerçek agent ikili dosyasını bu ortamın güncelleme anahtarıyla derler.
func buildAgent(t testing.TB, version string) string {
	t.Helper()
	if p, ok := builds.Load(version); ok {
		return p.(string)
	}
	pub, err := os.ReadFile(filepath.Join(st.Dir, "secrets", "update-pub.b64"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(st.Dir, "agent-"+version)
	c := exec.Command("go", "build", "-ldflags", "-X github.com/kurum/lms/internal/agent.Version="+version+" -X github.com/kurum/lms/internal/agent.UpdateKey="+strings.TrimSpace(string(pub)), "-o", out, "../../cmd/lms-agent")
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("agent derlenemedi: %v %s", err, b)
	}
	builds.Store(version, out)
	return out
}

// realAgent, ayrı süreçte çalışan gerçek agent'tır; servis yöneticisi gibi çıkınca yeniden başlatır.
type realAgent struct {
	bin, dir, id string
	env          []string
	mu           sync.Mutex
	cmd          *exec.Cmd
	stop         bool
	log          *os.File
	done         chan struct{}
}

func startAgent(t testing.TB, siteID, version string, env ...string) *realAgent {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("gerçek agent testleri root gerektirir")
	}
	tmp := t.TempDir()
	a := &realAgent{bin: filepath.Join(tmp, "lms-agent"), dir: filepath.Join(tmp, "data"), env: append(os.Environ(), env...)}
	b, err := os.ReadFile(buildAgent(t, version))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(a.bin, "install", "--no-service", "--dir", a.dir, "--server", st.Gateway, "--ca", filepath.Join(st.Dir, "secrets", "ca.pem"), "--code", enrollCode(t, siteID, 1))
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("kurulum: %v %s", err, out)
	}
	id, _, err := agent.LoadIdentity(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	a.id = id.DeviceID
	a.log, _ = os.Create(filepath.Join(tmp, "out.log"))
	a.start()
	t.Cleanup(func() {
		a.kill()
		if t.Failed() {
			b, _ := os.ReadFile(a.log.Name())
			t.Logf("agent günlüğü:\n%s", b[max(0, len(b)-4000):])
		}
	})
	return a
}

func (a *realAgent) start() {
	a.stop, a.done = false, make(chan struct{})
	go func() {
		defer close(a.done)
		for {
			a.mu.Lock()
			if a.stop {
				a.mu.Unlock()
				return
			}
			a.cmd = exec.Command(a.bin, "run", "--dir", a.dir)
			a.cmd.Env, a.cmd.Stderr, a.cmd.Stdout = a.env, a.log, a.log
			err := a.cmd.Start()
			a.mu.Unlock()
			if err == nil {
				_ = a.cmd.Wait()
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
}

// kill, elektrik kesintisi gibi davranır (SIGKILL).
func (a *realAgent) kill() {
	a.mu.Lock()
	a.stop = true
	if a.cmd != nil && a.cmd.Process != nil {
		_ = a.cmd.Process.Kill()
	}
	a.mu.Unlock()
	<-a.done
}

func deb(t testing.TB, name, version string, pad int) []byte {
	t.Helper()
	d := t.TempDir()
	_ = os.MkdirAll(filepath.Join(d, "DEBIAN"), 0o755)
	_ = os.MkdirAll(filepath.Join(d, "usr/share", name), 0o755)
	_ = os.WriteFile(filepath.Join(d, "DEBIAN/control"), []byte(fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: LMS Test <test@kurum.local>\nDescription: test\n", name, version)), 0o644)
	b := make([]byte, pad)
	for i := range b {
		b[i] = byte(i * 7919 >> 3)
	}
	_ = os.WriteFile(filepath.Join(d, "usr/share", name, "veri"), b, 0o644)
	out := filepath.Join(t.TempDir(), "x.deb")
	if o, err := exec.Command("dpkg-deb", "-Znone", "--root-owner-group", "-b", d, out).CombinedOutput(); err != nil {
		t.Skipf("dpkg-deb yok: %s", o)
	}
	r, _ := os.ReadFile(out)
	return r
}

func upload(t testing.TB, name, version string, b []byte) obj {
	t.Helper()
	return admin.ok(t, "POST", "/packages", form(b, name+".deb", "name", name, "version", version, "type", "deb", "detection_rule", `{"type":"dpkg","name":"`+name+`","fixed_version":"`+version+`"}`))
}

func deploy(t testing.TB, pk obj, dev, action string) obj {
	t.Helper()
	return admin.ok(t, "POST", "/software-deployments", obj{"name": action + " " + str(pk["name"]), "package_version_id": pk["id"], "action": action, "reboot_policy": "never", "notify_user": false, "target": obj{"type": "device", "ids": []string{dev}}})
}

func target(t testing.TB, dep obj) obj {
	t.Helper()
	l := admin.list(t, "/software-deployments/"+str(dep["id"])+"/targets")
	if len(l) == 0 {
		return obj{}
	}
	return l[0]
}

func pkgVersion(name string) string {
	b, _ := exec.Command("dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Version}", name).Output()
	return strings.TrimSpace(string(b))
}

// Gerçek agent: kayıt, envanter, paket kurma, indirme sırasında ölüm, bozuk içerik, kaldırma, kayıttan çıkma.
func TestRealAgentInstallsSoftware(t *testing.T) {
	s := site(t, "Gerçek")
	a := startAgent(t, s, "1.0.0")
	known(t, "software", a.id)
	eventually(t, "yazılım envanteri", func() bool { return len(admin.list(t, "/devices/"+a.id+"/software?limit=500")) > 50 })
	if x := admin.ok(t, "GET", "/devices/"+a.id, nil); x["agent_version"] != "1.0.0" || x["os_type"] != "linux" {
		t.Fatal(x)
	}
	// Agent hiçbir port dinlemez.
	if b, err := exec.Command("ss", "-ltnp").Output(); err == nil && strings.Contains(string(b), "lms-agent") {
		t.Fatalf("agent port dinliyor:\n%s", b)
	}
	name := "lms-test-" + platform.NewID()[24:]
	t.Cleanup(func() { _ = exec.Command("dpkg", "-P", name).Run() })
	pk := upload(t, name, "1.0", deb(t, name, "1.0", 100_000))
	dep := deploy(t, pk, a.id, "install")
	eventually(t, "kurulum", func() bool { return target(t, dep)["state"] == "done" })
	if pkgVersion(name) != "ii  1.0" {
		t.Fatal(pkgVersion(name))
	}
	eventually(t, "envanterde", func() bool {
		return len(admin.list(t, "/devices/"+a.id+"/software?search="+name)) == 1
	})

	// Yolda değiştirilen içerik asla çalıştırılmaz; ilk indirmede bozulur, yeniden denemede doğru gelir.
	pk2 := upload(t, name, "2.0", deb(t, name, "2.0", 3_000_000))
	key := "lms-content/" + platform.ContentKey(str(pk2["content_hash"]))
	st.S3.SetTamper(func(k string, b []byte) []byte {
		if k == key {
			b = append([]byte(nil), b...)
			b[len(b)/2] ^= 1
		}
		return b
	})
	dep = deploy(t, pk2, a.id, "install")
	eventually(t, "bozuk içerik indirildi", func() bool { return st.S3.Count(platform.ContentKey(str(pk2["content_hash"]))) > 0 })
	time.Sleep(time.Second)
	if pkgVersion(name) != "ii  1.0" {
		t.Fatal("hash'i tutmayan paket kuruldu")
	}
	st.S3.SetTamper(nil)
	a.kill() // elektrik kesintisi: görev yerel kuyrukta kalmalı
	if _, err := os.Stat(filepath.Join(a.dir, "content", str(pk2["content_hash"]))); err == nil {
		t.Fatal("bozuk içerik diskte bırakıldı")
	}
	if b, err := exec.Command("python3", "-c", "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute('UPDATE tasks SET next_at=0');c.commit()", filepath.Join(a.dir, "agent.db")).CombinedOutput(); err != nil {
		t.Logf("bekleme süresi kısaltılamadı: %s", b)
	}
	a.start()
	eventually(t, "yeniden başlatma sonrası kurulum", func() bool { return target(t, dep)["state"] == "done" })
	if pkgVersion(name) != "ii  2.0" {
		t.Fatal(pkgVersion(name))
	}

	dep = deploy(t, pk2, a.id, "uninstall")
	eventually(t, "kaldırma", func() bool { return target(t, dep)["state"] == "done" })
	if strings.HasPrefix(pkgVersion(name), "ii") {
		t.Fatal("paket hâlâ kurulu")
	}

	admin.ok(t, "POST", "/devices/"+a.id+"/retire", nil)
	eventually(t, "anahtarın silinmesi", func() bool { _, err := os.Stat(filepath.Join(a.dir, "device.key")); return err != nil })
}

// Sunucuya ulaşılamazken tamamlanan işin raporu kaybolmaz.
func TestRealAgentKeepsReportsWhileOffline(t *testing.T) {
	a := startAgent(t, site(t, "Çevrimdışı"), "1.0.0")
	known(t, "software", a.id)
	name := "lms-test-" + platform.NewID()[24:]
	t.Cleanup(func() { _ = exec.Command("dpkg", "-P", name).Run() })
	eventually(t, "ilk envanter", func() bool { return len(admin.list(t, "/devices/"+a.id+"/software?limit=5")) == 5 })
	a.kill()
	dep := deploy(t, upload(t, name, "1.0", deb(t, name, "1.0", 1000)), a.id, "install")
	eventually(t, "görev", func() bool {
		var n int
		_ = st.Apps["endpoint-core"].DB.QueryRow(context.Background(), "SELECT count(*) FROM agent_tasks WHERE device_id=$1 AND type='software.install'", a.id).Scan(&n)
		return n == 1
	})
	a.start()
	eventually(t, "kurulum", func() bool { return target(t, dep)["state"] == "done" })
	if target(t, dep)["log"] == "" {
		t.Fatal("kurulum günlüğü boş")
	}
}

// Agent kendini günceller: yalnızca çevrimdışı anahtarla imzalanmış sürüm kabul edilir.
func TestRealAgentSelfUpdate(t *testing.T) {
	a := startAgent(t, site(t, "Güncelleme"), "1.0.0")
	known(t, "software", a.id)
	file := buildAgent(t, "1.0.1")
	b, _ := os.ReadFile(file)
	plat := "linux/" + goarch()
	sig, err := setup.SignAgent(filepath.Join(st.Dir, "secrets", "update-key.pem"), file, "1.0.1", plat)
	if err != nil {
		t.Fatal(err)
	}
	up := func(v, s string) (int, obj) {
		return admin.do("POST", "/packages", form(b, "lms-agent", "name", "LMS Agent "+plat, "version", v, "type", "agent", "platform", plat, "signature", s))
	}
	if code, r := up("1.0.2", sig); code != 422 {
		t.Fatal("başka sürümün imzası kabul edildi", code, r)
	}
	code, pk := up("1.0.1", sig)
	if code != 201 {
		t.Fatal(code, pk)
	}
	dep := deploy(t, pk, a.id, "install")
	eventually(t, "güncelleme", func() bool { return target(t, dep)["state"] == "done" })
	eventually(t, "yeni sürüm", func() bool { return admin.ok(t, "GET", "/devices/"+a.id, nil)["agent_version"] == "1.0.1" })
}

func goarch() string {
	b, _ := exec.Command("go", "env", "GOARCH").Output()
	return strings.TrimSpace(string(b))
}

// Uzak destek: gerçek ekran (Xvfb), kullanıcı onayı ve klavye/fare.
func TestRealAgentRemoteScreen(t *testing.T) {
	if _, err := exec.LookPath("Xvfb"); err != nil {
		t.Skip("Xvfb yok")
	}
	x := exec.Command("Xvfb", ":97", "-screen", "0", "800x600x24", "-nolisten", "tcp")
	if err := x.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = x.Process.Kill(); _ = x.Wait() }()
	fake := t.TempDir()
	answer := filepath.Join(fake, "yanit")
	_ = os.WriteFile(filepath.Join(fake, "zenity"), []byte("#!/bin/sh\necho \"$@\" >> "+fake+"/sorular\n[ -f "+answer+" ]\n"), 0o755)
	ses := exec.Command("sleep", "120") // masaüstü oturumundaki kullanıcı süreci
	ses.Env = append(os.Environ(), "DISPLAY=:97")
	_ = ses.Start()
	defer func() { _ = ses.Process.Kill(); _ = ses.Wait() }()
	a := startAgent(t, site(t, "Uzak gerçek"), "1.0.0", "PATH="+fake+":"+os.Getenv("PATH"))
	known(t, "remote", a.id)
	known(t, "pam", a.id)
	var id string
	open := func() *websocket.Conn {
		eventually(t, "oturum açılabilir", func() bool {
			code, r := admin.do("POST", "/remote/sessions", obj{"device_id": a.id, "reason": "Ekran testi"})
			id = str(r["id"])
			return code == 201
		})
		ws := dialWS(t, http.DefaultClient, st.API+"/api/v1/remote/sessions/"+id+"/ws")
		send(t, ws, obj{"token": admin.token})
		return ws
	}
	ws := open()
	eventually(t, "kullanıcı reddi", func() bool { return admin.ok(t, "GET", "/remote/sessions/"+id, nil)["state"] == "denied" })
	ws.CloseNow()
	_ = os.WriteFile(answer, nil, 0o644)
	ws = open()
	defer ws.CloseNow()
	readJSON(t, ws, func(o obj) bool { return o["state"] == "active" })
	f := readJSON(t, ws, func(o obj) bool { return o["binary"] != nil })
	raw := []byte(str(f["binary"]))
	img, err := jpeg.Decode(bytes.NewReader(raw[bytes.Index(raw, []byte{0xff, 0xd8}):]))
	if err != nil || img.Bounds().Dx() != 800 {
		t.Fatal("ekran görüntüsü okunamadı", err)
	}
	send(t, ws, obj{"type": "mouse", "action": "move", "x": 0.5, "y": 0.25})
	eventually(t, "fare", func() bool {
		b, err := exec.Command("env", "DISPLAY=:97", "xdotool", "getmouselocation").Output()
		return err != nil || strings.HasPrefix(string(b), "x:400 y:150")
	})
	q, _ := os.ReadFile(filepath.Join(fake, "sorular"))
	if !strings.Contains(string(q), "Ekran testi") {
		t.Fatalf("onay penceresinde neden yok: %s", q)
	}
	admin.ok(t, "DELETE", "/remote/sessions/"+id, nil)
}

// Şubedeki 50 cihaz aynı paketi ister, merkezden tek indirme yapılır.
func TestDistributionNodeSavesWAN(t *testing.T) {
	s := site(t, "Şube")
	dir := t.TempDir()
	ca, _ := os.ReadFile(filepath.Join(st.Dir, "secrets", "ca.pem"))
	code := str(admin.ok(t, "POST", "/enrollments", obj{"site_id": s, "max_uses": 1, "kind": "distribution_node"})["code"])
	ln := freePort(t)
	lan := "https://127.0.0.1:" + ln
	id, key, err := agent.Enroll(context.Background(), st.Gateway, string(ca), code, node.EnrollBody(lan, []string{"127.0.0.1"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.SaveIdentity(dir, id, key); err != nil {
		t.Fatal(err)
	}
	n, err := node.New(dir, lan, 20<<20, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := n.Listen(ctx, "127.0.0.1:"+ln); err != nil {
		t.Fatal(err)
	}
	if err := n.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	ds := enrollN(t, s, "linux", 50)
	ids := []string{}
	for _, d := range ds {
		ids = append(ids, d.id)
	}
	known(t, "software", ids...)
	name := "sube-" + platform.NewID()[24:]
	pk := upload(t, name, "1.0", deb(t, name, "1.0", 4_000_000))
	admin.ok(t, "POST", "/software-deployments", obj{"name": name, "package_version_id": pk["id"], "target": obj{"type": "site", "ids": []string{s}}})
	eventually(t, "görevler", func() bool {
		return ds[49].tasks(t).find("type", "software.install") != nil && ds[0].tasks(t).find("type", "software.install") != nil
	})
	hash := str(pk["content_hash"])
	errs := make(chan error, 50)
	for i, d := range ds {
		go func() {
			cl, err := agent.NewClient(&agent.Identity{Server: st.Gateway, DeviceID: d.id, CertPEM: d.cert, CAPEM: string(ca)}, d.key)
			if err == nil {
				_, err = cl.Fetch(ctx, hash, filepath.Join(dir, fmt.Sprint("pc", i)))
			}
			errs <- err
		}()
	}
	for range ds {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if c := st.S3.Count(platform.ContentKey(hash)); c != 1 {
		t.Fatalf("merkezden %d indirme yapıldı", c)
	}
	if err := n.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Sertifikasız istemci içerik alamaz.
	r, err := gwClient(nil).Get(lan + "/content/" + hash)
	if err != nil || r.StatusCode != 401 {
		t.Fatal("sertifikasız erişim", err)
	}
	r.Body.Close()
	// Dağıtım sunucusu kapanırsa cihazlar merkeze döner.
	cancel()
	d := enroll(t, s, "linux")
	known(t, "software", d.id)
	dep := deploy(t, pk, d.id, "install")
	_ = dep
	d.wait(t, "software.install")
	cl, _ := agent.NewClient(&agent.Identity{Server: st.Gateway, DeviceID: d.id, CertPEM: d.cert, CAPEM: string(ca)}, d.key)
	if _, err := cl.Fetch(context.Background(), hash, filepath.Join(dir, "yedek")); err != nil {
		t.Fatal(err)
	}
	if c := st.S3.Count(platform.ContentKey(hash)); c != 2 {
		t.Fatalf("merkeze dönülmedi: %d", c)
	}
}
