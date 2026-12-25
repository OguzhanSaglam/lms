package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/platform"
	"golang.org/x/crypto/nacl/box"
)

// Politika döngüsü ve olaydan otomatik talep köprüsü (P4, P9).
func TestPolicyComplianceOpensTicket(t *testing.T) {
	s := site(t, "Politika")
	d := enroll(t, s, "windows")
	pol := admin.ok(t, "POST", "/policies", obj{"name": "Güvenlik " + platform.NewID(), "type": "security", "definition": obj{"settings": obj{"firewall": true}}})
	admin.ok(t, "POST", "/policies/"+str(pol["id"])+"/assign", obj{"target": obj{"type": "site", "ids": []string{s}}})
	if up := d.refresh(t, nil)["policy_updates"].([]any); len(up) != 1 {
		t.Fatal(up)
	}
	if ps := d.ok(t, "GET", "/policies", nil)["policies"].([]any); len(ps) != 1 {
		t.Fatal(ps)
	}
	d.refresh(t, obj{"agent_version": "1.0.0", "last_policy_versions": obj{str(pol["id"]): 1}, "policy_states": []obj{{"policy_id": pol["id"], "version": 1, "state": "non_compliant", "error": "Güvenlik duvarı kapalı"}}})
	if x := admin.ok(t, "GET", "/devices/"+d.id, nil); x["compliance_state"] != "non_compliant" {
		t.Fatal(x["compliance_state"])
	}
	var tk obj
	eventually(t, "otomatik talep", func() bool { tk = admin.list(t, "/tickets?limit=200").find("device_id", d.id); return tk != nil })
	if tk["priority"] != "medium" || tk["team_name"] != "Sistem ve ağ" {
		t.Fatal(tk)
	}
	c := admin.ok(t, "GET", "/policies/"+str(pol["id"])+"/compliance", nil)
	if c["non_compliant"].(float64) != 1 {
		t.Fatal(c)
	}
}

func addPatch(t testing.TB, cvss float64, cve string, extra obj) string {
	t.Helper()
	b := obj{"vendor_id": "KB" + platform.NewID()[24:], "title": "Test yaması", "cvss_score": cvss, "os_type": "windows", "cves": []string{cve}, "detection": obj{"type": "kb", "name": "KB1"}}
	for k, v := range extra {
		b[k] = v
	}
	return str(admin.ok(t, "POST", "/patches", b)["id"])
}

// P7 kabul kriteri: 100 cihazda eksik yama doğru çıkar, dalgalar kendiliğinden ilerler.
func TestPatchWavesAcross100Devices(t *testing.T) {
	s := site(t, "Yama")
	ds := enrollN(t, s, "windows", 100)
	pid := addPatch(t, 7.5, "CVE-2026-10001", nil)
	ids := []string{}
	for i, d := range ds {
		ids = append(ids, d.id)
		body := obj{"missing_patches": []string{pid}, "installed_patches": []string{}}
		if i < 20 { // 20 cihazda zaten kurulu
			body = obj{"missing_patches": []string{}, "installed_patches": []string{pid}}
		}
		if c, r := d.do("POST", "/scan-results", body); c != 202 {
			t.Fatal(c, r)
		}
	}
	known(t, "patch", ids...)
	eventually(t, "tarama sonuçları", func() bool {
		p := admin.list(t, "/patches?missing=true&limit=200").find("id", pid)
		return p != nil && p["missing_count"].(float64) == 80 && p["installed_count"].(float64) == 20
	})
	dep := admin.ok(t, "POST", "/patch-deployments", obj{"name": "Dalga testi", "patch_ids": []string{pid}, "target": obj{"type": "site", "ids": []string{s}}, "waves": []obj{{"percent": 5, "soak_minutes": 0}, {"percent": 25, "soak_minutes": 0}, {"percent": 100, "soak_minutes": 0}}})
	id := str(dep["id"])
	w := dep["wave_stats"].([]any)
	if dep["total"].(float64) != 80 || w[0].(obj)["total"].(float64) != 4 || w[1].(obj)["total"].(float64) != 16 || w[2].(obj)["total"].(float64) != 60 {
		t.Fatalf("dalga büyüklükleri yanlış: %v", w)
	}
	time.Sleep(700 * time.Millisecond)
	if x := admin.ok(t, "GET", "/patch-deployments/"+id, nil); x["current_wave"].(float64) != 1 {
		t.Fatal("pilot bitmeden ikinci dalga açıldı")
	}
	done := map[string]bool{}
	end := time.Now().Add(60 * time.Second)
	for {
		x := admin.ok(t, "GET", "/patch-deployments/"+id, nil)
		if x["status"] == "completed" {
			if x["succeeded"].(float64) != 80 {
				t.Fatal(x)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("dağıtım tamamlanmadı", x["status"], x["succeeded"], x["pause_reason"])
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		sem := make(chan struct{}, 12)
		for _, d := range ds {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				for _, x := range d.tasks(t) {
					mu.Lock()
					dup := done[str(x["id"])]
					done[str(x["id"])] = true
					mu.Unlock()
					if x["type"] == "patch.install" && !dup {
						d.report(t, x, "done", obj{"exit_code": 0})
					}
				}
			}()
		}
		wg.Wait()
	}
	eventually(t, "kurulu durumu", func() bool {
		return admin.list(t, "/patches?limit=200").find("id", pid)["installed_count"].(float64) == 100
	})
}

func TestPatchPausesOnFailureAndOpensTicket(t *testing.T) {
	s := site(t, "Hata")
	ds := enrollN(t, s, "windows", 5)
	pid := addPatch(t, 7.5, "CVE-2026-10002", nil)
	ids := []string{}
	for _, d := range ds {
		ids = append(ids, d.id)
	}
	known(t, "patch", ids...)
	name := "Bozuk dağıtım " + platform.NewID()[24:]
	dep := admin.ok(t, "POST", "/patch-deployments", obj{"name": name, "patch_ids": []string{pid}, "target": obj{"type": "site", "ids": []string{s}}, "waves": []obj{{"percent": 40, "soak_minutes": 0}, {"percent": 100, "soak_minutes": 0}}, "max_failure_percent": 20})
	attempts := 0
	eventually(t, "duraklama", func() bool {
		for _, d := range ds {
			for _, x := range d.tasks(t) {
				if x["type"] == "patch.install" && x["not_before"] == nil || attempts > 0 && x["type"] == "patch.install" {
					d.report(t, x, "failed", obj{"exit_code": 1, "error": "Yeterli disk alanı yok"})
					attempts++
				}
			}
		}
		return admin.ok(t, "GET", "/patch-deployments/"+str(dep["id"]), nil)["status"] == "paused"
	})
	x := admin.ok(t, "GET", "/patch-deployments/"+str(dep["id"]), nil)
	if x["current_wave"].(float64) != 1 || attempts < 3 {
		t.Fatalf("yeniden deneme ya da durdurma yanlış: deneme %d %v", attempts, x)
	}
	eventually(t, "talep", func() bool {
		return admin.list(t, "/tickets?limit=300").find("title", "Yama dağıtımı durdu: "+name) != nil
	})
}

// P14 kabul kriteri: kritik CVE bulunan cihaza giderim görevi ve talep açılır.
func TestCriticalCVECreatesRemediationAndTicket(t *testing.T) {
	d := enroll(t, site(t, "Zafiyet"), "windows")
	cve := fmt.Sprintf("CVE-2026-%d", 20000+time.Now().UnixNano()%70000)
	pid := addPatch(t, 9.8, cve, nil)
	known(t, "vulnerability", d.id)
	known(t, "patch", d.id)
	d.do("POST", "/scan-results", obj{"missing_patches": []string{pid}})
	x := d.wait(t, "patch.install")
	if x["payload"].(obj)["patch_id"] != pid {
		t.Fatal(x)
	}
	eventually(t, "talep", func() bool {
		return admin.list(t, "/tickets?limit=300").find("title", d.host+": "+cve+" kritik zafiyeti") != nil
	})
	d.do("POST", "/scan-results", obj{"installed_patches": []string{pid}})
	eventually(t, "giderildi", func() bool {
		v := admin.list(t, "/device-vulnerabilities?device_id="+d.id)
		return len(v) == 1 && v[0]["state"] == "remediated"
	})
}

func TestVulnerabilityByInstalledVersion(t *testing.T) {
	d := enroll(t, site(t, "Surum"), "windows")
	known(t, "vulnerability", d.id)
	prod := "Arsivci" + platform.NewID()[24:]
	send := func(v string) {
		d.do("POST", "/inventory", obj{"software": []obj{{"name": prod + " (x64)", "version": v}}})
	}
	send("24.08")
	eventually(t, "yazılım", func() bool {
		var n int
		_ = st.Apps["vulnerability"].DB.QueryRow(context.Background(), "SELECT count(*) FROM installed_software WHERE device_id=$1", d.id).Scan(&n)
		return n == 1
	})
	v := admin.ok(t, "POST", "/vulnerabilities", obj{"cve_id": fmt.Sprintf("CVE-2025-%d", 10000+time.Now().UnixNano()%80000), "title": "Arşiv açığı", "cvss": 7.8, "product": prod, "fixed_version": "25.01"})
	eventually(t, "etkilenen", func() bool {
		return admin.list(t, "/vulnerabilities?search="+prod).find("id", v["id"])["affected_count"].(float64) == 1
	})
	send("25.01")
	eventually(t, "giderim", func() bool {
		return admin.list(t, "/vulnerabilities?search="+prod).find("id", v["id"])["affected_count"].(float64) == 0
	})
}

// P8: paket yükleme, hash, içerik yetkilendirme ve presigned indirme.
func TestSoftwareDeployment(t *testing.T) {
	s := site(t, "Yazilim")
	d, other := enroll(t, s, "linux"), enroll(t, s, "windows")
	known(t, "software", d.id, other.id)
	body := append([]byte("!<arch>\n"), make([]byte, 100_000)...)
	_, _ = rand.Read(body[8:])
	admin.fails(t, 422, "POST", "/packages", form([]byte("MZ sahte"), "a.deb", "name", "araç", "version", "1", "type", "deb"))
	pk := admin.ok(t, "POST", "/packages", form(body, "arac_1.0.deb", "name", "arac-"+platform.NewID()[24:], "version", "1.0", "type", "deb"))
	h := sha256.Sum256(body)
	if pk["content_hash"] != hex.EncodeToString(h[:]) {
		t.Fatal("hash yanlış")
	}
	other.fails(t, 403, "POST", "/content/token", obj{"content_hash": pk["content_hash"]}) // görevi olmayan cihaz içerik alamaz
	dep := admin.ok(t, "POST", "/software-deployments", obj{"name": "Araç", "package_version_id": pk["id"], "target": obj{"type": "site", "ids": []string{s}}})
	if dep["total"].(float64) != 1 {
		t.Fatal("deb paketi yalnızca linux cihaza gitmeli", dep)
	}
	x := d.wait(t, "software.install")
	tok := d.ok(t, "POST", "/content/token", obj{"content_hash": pk["content_hash"]})
	r, err := gwClient(nil).Get(str(tok["download_url"]))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if sha256.Sum256(got) != h {
		t.Fatal("indirilen içerik farklı")
	}
	d.report(t, x, "running", nil)
	d.report(t, x, "done", obj{"exit_code": 0, "log": "kuruldu"})
	d.report(t, x, "done", obj{"exit_code": 0}) // yinelenen rapor sorun çıkarmaz
	eventually(t, "tamamlandı", func() bool {
		return admin.list(t, "/software-deployments").find("id", dep["id"])["status"] == "completed"
	})
	other.fails(t, 404, "POST", "/tasks/"+str(x["id"])+"/status", obj{"state": "failed"}) // başkasının görevi raporlanamaz
}

// P9: talep yaşam döngüsü, onay zinciri ve SLA ihlali.
func TestTicketLifecycle(t *testing.T) {
	enduser, desk := user(t, "user", "global", nil), user(t, "helpdesk", "global", nil)
	uid := meID(t, desk)
	eventually(t, "teknisyen", func() bool { return admin.list(t, "/technicians?limit=500").find("id", uid) != nil })
	tk := enduser.ok(t, "POST", "/tickets", obj{"title": "Outlook açılmıyor", "description": "Sabahtan beri"})
	id := str(tk["id"])
	enduser.fails(t, 403, "POST", "/tickets", obj{"title": "x", "priority": "critical"})
	enduser.fails(t, 403, "PATCH", "/tickets/"+id, obj{"status": "in_progress"})
	enduser.fails(t, 403, "POST", "/tickets/"+id+"/comments", obj{"body": "x", "is_internal": true})
	if l := enduser.list(t, "/tickets"); len(l) != 1 {
		t.Fatal("son kullanıcı başkalarının taleplerini görüyor", len(l))
	}
	desk.ok(t, "PATCH", "/tickets/"+id, obj{"assignee_id": uid})
	desk.fails(t, 409, "PATCH", "/tickets/"+id, obj{"status": "closed"})
	desk.ok(t, "PATCH", "/tickets/"+id, obj{"status": "in_progress"})
	desk.ok(t, "POST", "/tickets/"+id+"/comments", obj{"body": "Profil bozulmuş", "is_internal": true})
	desk.ok(t, "PATCH", "/tickets/"+id, obj{"status": "on_hold"})
	desk.ok(t, "PATCH", "/tickets/"+id, obj{"status": "in_progress"})
	desk.fails(t, 422, "PATCH", "/tickets/"+id, obj{"status": "resolved"})
	desk.ok(t, "PATCH", "/tickets/"+id, obj{"status": "resolved", "resolution": "Profil yeniden oluşturuldu"})
	x := enduser.ok(t, "GET", "/tickets/"+id, nil)
	if x["status"] != "resolved" || x["sla_state"] != "met" || len(x["comments"].([]any)) != 0 {
		t.Fatal(x["status"], x["sla_state"], x["comments"])
	}
	if h := x["history"].([]any); len(h) < 6 {
		t.Fatal("geçmiş eksik", len(h))
	}
	// SLA ihlali
	tk = desk.ok(t, "POST", "/tickets", obj{"title": "Geciken", "priority": "critical"})
	_, _ = st.Apps["itsm"].DB.Exec(context.Background(), "UPDATE tickets SET due_at=now()-interval '1 minute' WHERE id=$1", tk["id"])
	eventually(t, "SLA ihlali", func() bool {
		var n int
		_ = st.Apps["itsm"].DB.QueryRow(context.Background(), "SELECT count(*) FROM sla_breaches WHERE ticket_id=$1 AND sla_type='resolution'", tk["id"]).Scan(&n)
		return n == 1
	})
}

func TestCatalogApprovalChain(t *testing.T) {
	a, b, u := user(t, "helpdesk", "global", nil), user(t, "helpdesk", "global", nil), user(t, "user", "global", nil)
	ida, idb := meID(t, a), meID(t, b)
	eventually(t, "onaycılar", func() bool {
		l := admin.list(t, "/technicians?limit=500")
		return l.find("id", ida) != nil && l.find("id", idb) != nil
	})
	it := admin.ok(t, "POST", "/catalog/items", obj{"name": "Sunucu erişimi " + platform.NewID()[24:], "approver_ids": []string{ida, idb}})
	tk := u.ok(t, "POST", "/catalog/requests", obj{"catalog_item_id": it["id"]})
	id := str(tk["id"])
	if tk["status"] != "awaiting_approval" {
		t.Fatal(tk)
	}
	b.fails(t, 403, "POST", "/tickets/"+id+"/approve", obj{"decision": "approved"}) // sıra a'da
	if len(a.list(t, "/approvals?state=pending")) != 1 || len(b.list(t, "/approvals?state=pending")) != 0 {
		t.Fatal("onay kuyruğu yanlış")
	}
	a.ok(t, "POST", "/tickets/"+id+"/approve", obj{"decision": "approved"})
	if r := b.ok(t, "POST", "/tickets/"+id+"/approve", obj{"decision": "approved"}); r["status"] != "new" {
		t.Fatal(r)
	}
}

// P10 kabul kriteri: kurulu > satın alınan ise lisans uyumsuz.
func TestLicenseCompliance(t *testing.T) {
	ds := enrollN(t, site(t, "Lisans"), "windows", 3)
	prod := "Cizim" + platform.NewID()[24:]
	for _, d := range ds {
		d.do("POST", "/inventory", obj{"software": []obj{{"name": prod + " 2026", "version": "1"}}})
	}
	l := admin.ok(t, "POST", "/licenses", obj{"product": prod, "match_pattern": prod + "%", "total_seats": 2})
	eventually(t, "lisans aşımı", func() bool {
		x := admin.list(t, "/licenses?search="+prod).find("id", l["id"])
		return x["used_seats"].(float64) == 3 && x["compliant"] == false
	})
	admin.ok(t, "POST", "/devices/"+ds[0].id+"/retire", obj{})
	eventually(t, "lisans boşaldı", func() bool { return admin.list(t, "/licenses?search="+prod).find("id", l["id"])["compliant"] == true })
	eventually(t, "varlık emekli", func() bool {
		return admin.list(t, "/assets?limit=500&status=retired").find("device_id", ds[0].id) != nil
	})
}

// P12 kabul kriteri: brute-force kuralı incident üretir, ITSM talebi açılır, kayıt kaybolmaz.
func TestSIEMBruteForce(t *testing.T) {
	src := admin.ok(t, "POST", "/siem/sources", obj{"name": "dc-" + platform.NewID()[24:]})
	in := client{base: st.API + "/api/v1", token: str(src["token"]), http: http.DefaultClient}
	ip := fmt.Sprintf("185.220.%d.%d", time.Now().UnixNano()%250, time.Now().UnixNano()/7%250)
	lines := []string{}
	for i := 0; i < 50; i++ {
		lines = append(lines, fmt.Sprintf(`{"EventID":4625,"TargetUserName":"y.demir","IpAddress":"%s","Computer":"DC-01"}`, ip))
	}
	in.ok(t, "POST", "/siem/ingest", strings.Join(lines, "\n"))
	time.Sleep(1500 * time.Millisecond)
	find := func() obj {
		for _, x := range admin.list(t, "/siem/incidents?limit=200") {
			if x["entities"].(obj)["source.ip"] == ip {
				return x
			}
		}
		return nil
	}
	if find() != nil {
		t.Fatal("başarılı giriş olmadan olay açıldı")
	}
	in.ok(t, "POST", "/siem/ingest", fmt.Sprintf(`{"EventID":4624,"TargetUserName":"y.demir","IpAddress":"%s","Computer":"DC-01"}`, ip))
	var inc obj
	eventually(t, "olay", func() bool { inc = find(); return inc != nil })
	if inc["severity"] != "critical" || inc["risk_score"].(float64) < 75 || inc["entities"].(obj)["user.name"] != "y.demir" {
		t.Fatal(inc)
	}
	if ev := admin.ok(t, "GET", "/siem/incidents/"+str(inc["id"]), nil)["events"].([]any); len(ev) < 51 {
		t.Fatalf("olay akışı eksik: %d", len(ev))
	}
	eventually(t, "ITSM talebi", func() bool {
		for _, x := range admin.list(t, "/tickets?limit=300&priority=critical") {
			if x["title"] == "Parola denemeleri sonrası başarılı giriş" {
				return true
			}
		}
		return false
	})
	admin.ok(t, "PATCH", "/siem/incidents/"+str(inc["id"]), obj{"status": "resolved"})
	bad := client{base: st.API + "/api/v1", token: "yanlis", http: http.DefaultClient}
	bad.fails(t, 401, "POST", "/siem/ingest", "x")
}

// P13 kabul kriteri: tek kök neden tek alarm olarak açılır.
func TestMonitoringRootCause(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	mk := func(n string, prt int, parent any) string {
		b := obj{"name": n, "ip": "127.0.0.1", "type": "router", "check": "tcp", "port": prt, "poll_interval_sec": 1}
		if parent != nil {
			b["parent_id"] = parent
		}
		return str(admin.ok(t, "POST", "/monitoring/nodes", b)["id"])
	}
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	p2 := l2.Addr().(*net.TCPAddr).Port
	root := mk("Yönlendirici", port, nil)
	child := mk("Erişim anahtarı", p2, root)
	eventually(t, "çalışıyor", func() bool {
		l := admin.list(t, "/monitoring/nodes")
		return l.find("id", root)["state"] == "up" && l.find("id", child)["state"] == "up"
	})
	ln.Close()
	l2.Close()
	var al obj
	eventually(t, "kök alarm", func() bool {
		al = admin.list(t, "/monitoring/alarms?root=true&state=active").find("node_id", root)
		return al != nil && al["suppressed_count"].(float64) == 1
	})
	if admin.list(t, "/monitoring/alarms?root=true&state=active").find("node_id", child) != nil {
		t.Fatal("alt cihaz ayrıca alarm üretti")
	}
	if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		t.Skip("port yeniden açılamadı")
	}
	defer ln.Close()
	eventually(t, "kapandı", func() bool { return admin.list(t, "/monitoring/alarms?state=cleared").find("id", al["id"]) != nil })
}

// P11 kabul kriteri: onaysız erişim reddedilir; parola düz metin tutulmaz; kullanım sonrası değişir.
func TestPAMApprovalRevealAndRotation(t *testing.T) {
	s := site(t, "PAM")
	d := enroll(t, s, "windows")
	known(t, "pam", d.id)
	req, appr := user(t, "technician", "global", nil), user(t, "security", "global", nil)
	vault := admin.list(t, "/pam/vaults")[0]["id"]
	const plain = "Eski-Parola-123456"
	sec := admin.ok(t, "POST", "/pam/secrets", obj{"vault_id": vault, "name": "yerel-" + d.host, "username": "Administrator", "value": plain, "device_id": d.id})
	ses := req.ok(t, "POST", "/pam/sessions", obj{"secret_id": sec["id"], "reason": "Servis kontrolü"})
	p := "/pam/sessions/" + str(ses["id"])
	req.fails(t, 403, "POST", p+"/reveal", obj{})
	req.fails(t, 403, "POST", p+"/approve", obj{}) // kendi isteğini onaylayamaz
	own := appr.ok(t, "POST", "/pam/sessions", obj{"secret_id": sec["id"], "reason": "Kendi isteğim"})
	if r := appr.fails(t, 403, "POST", "/pam/sessions/"+str(own["id"])+"/approve", obj{}); !strings.Contains(str(r["detail"]), "Kendi") {
		t.Fatal(r)
	}
	appr.ok(t, "POST", p+"/approve", obj{})
	appr.fails(t, 403, "POST", p+"/reveal", obj{}) // onaylayan da göremez
	if v := req.ok(t, "POST", p+"/reveal", obj{}); v["value"] != plain {
		t.Fatal(v)
	}
	db, ctx := st.Apps["pam"].DB, context.Background()
	for _, q := range []string{"SELECT count(*) FROM secrets WHERE encode(ciphertext,'escape') LIKE '%Eski-Parola%'", "SELECT count(*) FROM idempotency_keys WHERE body::text LIKE '%Eski-Parola%'", "SELECT count(*) FROM outbox WHERE payload::text LIKE '%Eski-Parola%'"} {
		var n int
		if err := db.QueryRow(ctx, q).Scan(&n); err != nil || n != 0 {
			t.Fatal("düz metin parola bulundu", q, err)
		}
	}
	req.ok(t, "POST", p+"/end", obj{})
	x := d.wait(t, "pam.rotate_local_admin")
	pub, _ := base64.StdEncoding.DecodeString(str(x["payload"].(obj)["public_key"]))
	k := [32]byte(pub)
	sealed, _ := box.SealAnonymous(nil, []byte("Yeni-Uretilen-Parola-9"), &k, rand.Reader)
	d.report(t, x, "done", obj{"result": obj{"sealed_password": base64.StdEncoding.EncodeToString(sealed)}})
	eventually(t, "rotasyon", func() bool {
		return admin.list(t, "/pam/secrets?limit=500").find("id", sec["id"])["version"].(float64) == 2
	})
	req.fails(t, 403, "POST", p+"/reveal", obj{}) // biten erişim
	ses = req.ok(t, "POST", "/pam/sessions", obj{"secret_id": sec["id"], "reason": "Yeni parola"})
	appr.ok(t, "POST", "/pam/sessions/"+str(ses["id"])+"/approve", obj{})
	if v := req.ok(t, "POST", "/pam/sessions/"+str(ses["id"])+"/reveal", obj{}); v["value"] != "Yeni-Uretilen-Parola-9" {
		t.Fatal(v)
	}
}

func dialWS(t testing.TB, c *http.Client, u string) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), strings.Replace(u, "http", "ws", 1), &websocket.DialOptions{HTTPClient: &http.Client{Transport: c.Transport}})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(8 << 20)
	return ws
}

func readJSON(t testing.TB, ws *websocket.Conn, want func(obj) bool) obj {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal("websocket:", err)
		}
		o := obj{}
		if typ == websocket.MessageBinary {
			o["binary"] = string(b)
		} else {
			_ = json.Unmarshal(b, &o)
		}
		if want(o) {
			return o
		}
	}
}

func send(t testing.TB, ws *websocket.Conn, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := ws.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteSessionConsentAndRecording(t *testing.T) {
	d := enroll(t, site(t, "Uzak"), "windows")
	known(t, "remote", d.id)
	known(t, "pam", d.id)
	notify := dialWS(t, d.http, d.base+"/ws")
	defer notify.CloseNow()
	tech := user(t, "technician", "global", nil)
	tech.fails(t, 403, "POST", "/remote/sessions", obj{"device_id": d.id, "unattended": true})
	admin.fails(t, 403, "POST", "/remote/sessions", obj{"device_id": d.id, "unattended": true}) // PAM onayı olmadan sessiz mod yok

	ses := tech.ok(t, "POST", "/remote/sessions", obj{"device_id": d.id, "reason": "Outlook"})
	id := str(ses["id"])
	n := readJSON(t, notify, func(o obj) bool { return o["type"] == "remote_request" })
	if n["data"].(obj)["session_id"] != id || n["data"].(obj)["consent"] != true {
		t.Fatal(n)
	}
	adm := dialWS(t, http.DefaultClient, st.API+"/api/v1/remote/sessions/"+id+"/ws")
	defer adm.CloseNow()
	send(t, adm, obj{"token": tech.token})
	readJSON(t, adm, func(o obj) bool { return o["state"] == "waiting_consent" })
	ag := dialWS(t, d.http, d.base+"/remote/"+id)
	defer ag.CloseNow()
	_ = ag.Write(context.Background(), websocket.MessageBinary, []byte("ONAYSIZ-KARE"))
	send(t, adm, obj{"type": "key", "key": "a"}) // onaydan önce iletilmemeli
	time.Sleep(300 * time.Millisecond)
	send(t, ag, obj{"type": "consent", "granted": true, "user": "elif"})
	readJSON(t, adm, func(o obj) bool {
		if o["binary"] != nil {
			t.Fatal("onaysız kare yöneticiye ulaştı")
		}
		return o["state"] == "active"
	})
	_ = ag.Write(context.Background(), websocket.MessageBinary, []byte("JPEG-1"))
	readJSON(t, adm, func(o obj) bool { return o["binary"] == "JPEG-1" })
	send(t, adm, obj{"type": "mouse", "x": 0.5, "y": 0.5, "action": "down"})
	readJSON(t, ag, func(o obj) bool {
		if o["type"] == "key" {
			t.Fatal("onaysız girdi cihaza ulaştı")
		}
		return o["type"] == "mouse"
	})
	tech.ok(t, "DELETE", "/remote/sessions/"+id, nil)
	readJSON(t, ag, func(o obj) bool { return o["state"] == "ended" })
	eventually(t, "kayıt", func() bool { return tech.ok(t, "GET", "/remote/sessions/"+id, nil)["recording_key"] != nil })
	tech.fails(t, 403, "GET", "/remote/sessions/"+id+"/recording", nil)
	raw := str(admin.ok(t, "GET", "/remote/sessions/"+id+"/recording", nil)["raw"])
	if !strings.HasSuffix(raw, "JPEG-1") {
		t.Fatalf("kayıt oynatılamadı: %q", raw)
	}
	// Reddedilen oturum
	ses = tech.ok(t, "POST", "/remote/sessions", obj{"device_id": d.id})
	ag2 := dialWS(t, d.http, d.base+"/remote/"+str(ses["id"]))
	defer ag2.CloseNow()
	time.Sleep(200 * time.Millisecond)
	send(t, ag2, obj{"type": "consent", "granted": false})
	eventually(t, "ret", func() bool { return tech.ok(t, "GET", "/remote/sessions/"+str(ses["id"]), nil)["state"] == "denied" })
}

func TestEDRDetectAndIsolate(t *testing.T) {
	d := enroll(t, site(t, "EDR"), "windows")
	known(t, "edr", d.id)
	d.do("POST", "/telemetry", obj{"samples": []obj{{"kind": "process", "name": "vssadmin.exe", "cmdline": "vssadmin delete shadows /all", "pid": 44}, {"kind": "process", "name": "notepad.exe", "cmdline": "notepad"}}})
	var th obj
	eventually(t, "tehdit", func() bool {
		th = admin.list(t, "/edr/threats?device_id="+d.id).find("severity", "critical")
		return th != nil
	})
	admin.ok(t, "POST", "/edr/containment", obj{"device_id": d.id, "threat_id": th["id"], "action": "isolate", "reason": "Fidye yazılımı şüphesi"})
	d.report(t, d.wait(t, "edr.isolate"), "done", nil)
	eventually(t, "yalıtıldı", func() bool { return admin.list(t, "/edr/threats?device_id="+d.id)[0]["status"] == "contained" })
	eventually(t, "filo görünümü", func() bool {
		for _, x := range admin.ok(t, "GET", "/reports/fleet", nil)["devices"].([]any) {
			if x.([]any)[0] == d.id {
				return x.([]any)[7].(float64) == 0 // yalıtılan tehdit açık sayılmaz
			}
		}
		return false
	})
}

func TestDLPPolicyReachesAgent(t *testing.T) {
	d := enroll(t, site(t, "DLP"), "windows")
	known(t, "dlp", d.id)
	pol := admin.ok(t, "POST", "/dlp/policies", obj{"name": "USB " + platform.NewID()[24:], "kind": "usb", "action": "block", "target": obj{"type": "device", "ids": []string{d.id}}})
	ps := d.ok(t, "GET", "/policies", nil)["policies"].([]any)
	if len(ps) != 1 || ps[0].(obj)["type"] != "dlp" {
		t.Fatal(ps)
	}
	d.do("POST", "/telemetry", obj{"samples": []obj{{"kind": "dlp", "policy_id": pol["id"], "rule_name": pol["name"], "action_taken": "blocked"}}})
	eventually(t, "veri koruma olayı", func() bool { return len(admin.list(t, "/dlp/events?device_id="+d.id)) == 1 })
}

func TestDEXScore(t *testing.T) {
	d := enroll(t, site(t, "DEX"), "windows")
	known(t, "dex", d.id)
	d.do("POST", "/telemetry", obj{"samples": []obj{{"kind": "dex", "boot_ms": 90000, "crash_count": 3, "hang_count": 5}}})
	eventually(t, "puan", func() bool {
		x := admin.list(t, "/dex/scores?search="+d.host)
		return len(x) == 1 && x[0]["score"].(float64) < 70
	})
}

func TestMobileLifecycle(t *testing.T) {
	m := admin.ok(t, "POST", "/mdm/devices", obj{"name": "iPhone", "platform": "ios", "site_id": site(t, "Mobil"), "user_email": "e@kurum.local"})
	prof := admin.ok(t, "POST", "/mdm/profiles", obj{"name": "Wi-Fi " + platform.NewID()[24:], "type": "wifi", "payload": obj{"ssid": "Kurum"}})
	ph := newClient()
	ph.fails(t, 401, "POST", "/mdm/checkin", obj{"enrollment_token": "yanlis"})
	r := ph.ok(t, "POST", "/mdm/checkin", obj{"enrollment_token": m["enrollment_token"], "os_version": "26.1"})
	ph.token = str(r["device_token"])
	ph.fails(t, 401, "POST", "/mdm/checkin", obj{"enrollment_token": m["enrollment_token"]})
	admin.ok(t, "POST", "/mdm/commands", obj{"device_id": m["id"], "type": "install_profile", "ref_id": prof["id"]})
	cmd := ph.ok(t, "POST", "/mdm/checkin", obj{})["commands"].([]any)[0].(obj)
	if cmd["payload"].(obj)["ssid"] != "Kurum" {
		t.Fatal(cmd)
	}
	admin.ok(t, "POST", "/mdm/commands", obj{"device_id": m["id"], "type": "wipe"})
	w := ph.ok(t, "POST", "/mdm/checkin", obj{"results": []obj{{"id": cmd["id"], "state": "done"}}})["commands"].([]any)[0].(obj)
	ph.ok(t, "POST", "/mdm/checkin", obj{"results": []obj{{"id": w["id"], "state": "done"}}})
	ph.fails(t, 401, "POST", "/mdm/checkin", obj{})
}

func TestReportsAndCSV(t *testing.T) {
	d := enroll(t, site(t, "Rapor"), "windows")
	known(t, "reporting", d.id)
	for _, k := range []string{"patch_compliance", "sla", "inventory", "license", "vulnerability"} {
		def := admin.ok(t, "POST", "/report-definitions", obj{"name": k + platform.NewID(), "kind": k, "schedule": "weekly"})
		run := admin.ok(t, "POST", "/report-definitions/"+str(def["id"])+"/run", obj{})
		if csv := str(admin.ok(t, "GET", "/report-runs/"+str(run["run_id"]), nil)["csv"]); !strings.Contains(csv, ";") {
			t.Fatal(k, csv)
		}
	}
	admin.ok(t, "GET", "/reports/overview", nil)
}

func TestNotificationWebhookAndConsoleWS(t *testing.T) {
	got := make(chan string, 50)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); got <- string(b) }))
	defer srv.Close()
	ch := admin.ok(t, "POST", "/notification-channels", obj{"name": "Slack", "type": "slack", "target": srv.URL, "min_severity": "low"})
	defer admin.do("DELETE", "/notification-channels/"+str(ch["id"]), nil)
	ws := dialWS(t, http.DefaultClient, st.API+"/api/v1/ws")
	defer ws.CloseNow()
	send(t, ws, obj{"token": admin.token})
	readJSON(t, ws, func(o obj) bool { return o["type"] == "ready" })
	time.Sleep(1200 * time.Millisecond)
	admin.ok(t, "POST", "/tickets", obj{"title": "Bildirim denemesi", "priority": "critical"})
	readJSON(t, ws, func(o obj) bool { return o["type"] == "itsm.ticket.created" })
	select {
	case b := <-got:
		if !strings.Contains(b, "Kritik talep") {
			t.Log("başka bildirim geldi:", b)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("bildirim gelmedi")
	}
	anon := dialWS(t, http.DefaultClient, st.API+"/api/v1/ws")
	send(t, anon, obj{"token": "sahte"})
	if _, _, err := anon.Read(context.Background()); err == nil {
		t.Fatal("sahte token ile canlı akış açıldı")
	}
}

// İşlenemeyen olay kaybolmaz: DLQ'ya alınır ve uyarı üretir (kural 7).
func TestPoisonEventGoesToDLQ(t *testing.T) {
	a := st.Apps["asset"]
	if err := st.Apps["agent-gateway"].Publish(context.Background(), platform.TopicInventoryUpdated, "x", obj{"device_id": "uuid-degil", "software": []obj{}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "DLQ", func() bool { return a.Metrics.Get("dead_letters_total", "topic", platform.TopicInventoryUpdated) >= 1 })
}
