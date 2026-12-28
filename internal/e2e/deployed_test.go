package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/svc/identity"
)

// TestDeployed, kurulmuş bir sistemi gerçek altyapısıyla (Kafka, OpenSearch, S3 deposu, ClamAV, PostgreSQL, Redis) sınar.
// Çalıştırmak için LMS_REMOTE_* değişkenleri verilir; örnekleri .github/workflows/install.yml içindedir.
// LMS_REMOTE_DISRUPT: sınama sırasında altyapıyı yeniden başlatan komut.
func TestDeployed(t *testing.T) {
	if remote == "" {
		t.Skip("LMS_REMOTE_API tanımlı değil")
	}
	until := func(what string, d time.Duration, f func() bool) {
		t.Helper()
		for end := time.Now().Add(d); !f(); time.Sleep(2 * time.Second) {
			if time.Now().After(end) {
				t.Fatalf("zaman aşımı: %s", what)
			}
		}
	}
	fresh := func() {
		t.Helper()
		code, r := admin.do("POST", "/auth/refresh", obj{})
		if code != 200 { // http üzerinden (port-forward) Secure çerez gönderilmez; yeniden girilir
			var c *client
			until("yeniden giriş", 3*time.Minute, func() bool { c = again(); return c != nil })
			admin = c
			return
		}
		admin.token = str(r["access_token"])
	}
	s := site(t, "Kurulum")

	// Gerçek agent, gerçek adres ve sertifikayla kaydolur; envanter Kafka üzerinden işlenir.
	a := startAgent(t, s, "1.0.0")
	until("yazılım envanteri", 3*time.Minute, func() bool { return len(admin.list(t, "/devices/"+a.id+"/software?limit=200")) > 50 })
	if x := admin.ok(t, "GET", "/devices/"+a.id, nil); x["os_type"] != "linux" || x["status"] != "active" {
		t.Fatal(x)
	}
	t.Log("cihaz kaydı ve envanter: tamam")

	// Paket: ClamAV taraması, nesne deposu, dağıtım, kurulum.
	name := "lms-test-" + platform.NewID()[24:]
	t.Cleanup(func() { _ = exec.Command("dpkg", "-P", name).Run() })
	var pk obj
	until("ClamAV hazır, paket yüklendi", 8*time.Minute, func() bool { // ilk açılışta imza veritabanı iner
		code, r := admin.do("POST", "/packages", form(deb(t, name, "1.0", 200_000), name+".deb", "name", name, "version", "1.0", "type", "deb", "detection_rule", `{"type":"dpkg","name":"`+name+`","fixed_version":"1.0"}`))
		if pk = r; code != 201 {
			t.Log(code, r["detail"])
			time.Sleep(8 * time.Second)
		}
		return code == 201
	})
	if pk["scan_status"] != "clean" {
		t.Fatal("paket taranmadı", pk)
	}
	eicar := `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
	if code, r := admin.do("POST", "/packages", form([]byte("#!/bin/sh\n"+eicar), "x.sh", "name", "eicar", "version", "1", "type", "script")); code == 201 {
		if code, r = admin.do("POST", "/packages", form([]byte(eicar), "x.sh", "name", "eicar2", "version", "1", "type", "script")); code == 201 {
			t.Fatal("zararlı dosya kabul edildi", r)
		}
	} else {
		t.Log("zararlı dosya:", code, r["detail"])
	}
	fresh()
	dep := deploy(t, pk, a.id, "install")
	until("paket kuruldu", 4*time.Minute, func() bool { return target(t, dep)["state"] == "done" })
	if pkgVersion(name) != "ii  1.0" {
		t.Fatal(pkgVersion(name))
	}
	t.Log("paket tarama, depolama ve kurulum: tamam")

	// Log: OpenSearch'te aranır, kural olayı açar.
	src := admin.ok(t, "POST", "/siem/sources", obj{"name": "kaynak-" + platform.NewID()[24:]})
	in := client{base: st.API + "/api/v1", token: str(src["token"]), http: newClient().http}
	find := func(q string) bool {
		code, x := admin.do("POST", "/siem/search", obj{"q": q, "minutes": 60})
		n, _ := x["total"].(float64)
		return code == 200 && n > 0
	}
	mark := "ISARET" + strings.ToUpper(platform.NewID()[24:])
	in.ok(t, "POST", "/siem/ingest", mark+" user=ali src=10.1.1.1")
	until("OpenSearch araması", 3*time.Minute, func() bool { return find(mark) })
	ip := fmt.Sprintf("185.220.%d.%d", time.Now().UnixNano()%250, time.Now().UnixNano()/7%250)
	var lines []string
	for range 50 {
		lines = append(lines, fmt.Sprintf(`{"EventID":4625,"TargetUserName":"y.demir","IpAddress":"%s","Computer":"DC-01"}`, ip))
	}
	in.ok(t, "POST", "/siem/ingest", strings.Join(lines, "\n"))
	time.Sleep(5 * time.Second)
	in.ok(t, "POST", "/siem/ingest", fmt.Sprintf(`{"EventID":4624,"TargetUserName":"y.demir","IpAddress":"%s","Computer":"DC-01"}`, ip))
	until("güvenlik olayı", 2*time.Minute, func() bool {
		for _, x := range admin.list(t, "/siem/incidents?limit=200") {
			if x["entities"].(obj)["source.ip"] == ip {
				return true
			}
		}
		return false
	})
	t.Log("log arama ve olay kuralı: tamam")

	// Altyapı sınama ortasında yeniden başlatılır: bekleyen iş ve loglar kaybolmamalı.
	if cmd := os.Getenv("LMS_REMOTE_DISRUPT"); cmd != "" {
		fresh()
		mark2 := "KESINTI" + strings.ToUpper(platform.NewID()[24:])
		done := make(chan string, 1)
		go func() { b, err := exec.Command("sh", "-c", cmd).CombinedOutput(); done <- fmt.Sprint(string(b), err) }()
		time.Sleep(2 * time.Second)
		sent := false
		until("kesintide log kabulü", 5*time.Minute, func() bool {
			if !sent {
				code, _ := in.do("POST", "/siem/ingest", mark2+" user=veli src=10.1.1.2")
				sent = code == 202
			}
			return sent
		})
		t.Log("kesinti:", <-done)
		until("kesintide gelen log", 6*time.Minute, func() bool { return find(mark2) })
		fresh()
		dep = deploy(t, pk, a.id, "uninstall")
		until("kesinti sonrası görev", 6*time.Minute, func() bool { return target(t, dep)["state"] == "done" })
		t.Log("altyapı kesintisi: tamam")
	}
	fresh()
	until("denetim zinciri", time.Minute, func() bool {
		code, r := admin.do("GET", "/audit-events/verify", nil)
		return code == 200 && r["intact"] == true && r["checked"].(float64) > 5
	})
	if r, err := newClient().http.Get(st.API + "/"); err != nil || r.StatusCode != 200 {
		t.Fatal("konsol", err)
	} else {
		r.Body.Close()
	}
}

// again, ikinci girişi yapar; TOTP kodu bir kez kullanılabildiği için yeni kod beklenebilir.
func again() *client {
	c := newClient()
	code, r := c.do("POST", "/auth/login", obj{"email": os.Getenv("LMS_REMOTE_EMAIL"), "password": os.Getenv("LMS_REMOTE_PASSWORD")})
	if code != 200 {
		return nil
	}
	c.secret = admin.secret
	code, r = c.do("POST", "/auth/mfa", obj{"challenge": r["challenge"], "code": identity.TOTPNow(c.secret)})
	if code != 200 {
		time.Sleep(20 * time.Second)
		return nil
	}
	c.token = str(r["access_token"])
	return c
}
