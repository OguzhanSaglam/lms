package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kurum/lms/internal/pki"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/svc/identity"
)

func role(t testing.TB, name string) string {
	t.Helper()
	r := admin.list(t, "/roles?limit=100").find("name", name)
	if r == nil {
		t.Fatal("rol yok: " + name)
	}
	return str(r["id"])
}

func user(t testing.TB, roleName, scope string, scopeID any) *client {
	t.Helper()
	mail := roleName + "-" + platform.NewID()[24:] + "@kurum.local"
	admin.ok(t, "POST", "/users", obj{"email": mail, "display_name": roleName, "password": "parola-parola-1", "roles": []obj{{"role_id": role(t, roleName), "scope_type": scope, "scope_id": scopeID}}})
	return login(mail, "parola-parola-1")
}

func meID(t testing.TB, c *client) string { return str(c.ok(t, "GET", "/me", nil)["id"]) }

func TestAgentRequiresValidCertificate(t *testing.T) {
	none := client{base: st.Gateway + "/agent/v1", http: gwClient(nil)}
	none.fails(t, 401, "POST", "/refresh", obj{})

	// Aynı ada sahip sahte otoriteden alınmış sertifika TLS aşamasında reddedilir.
	fake, _, err := pki.NewCA("LMS Cihaz Otoritesi", 1)
	if err != nil {
		t.Fatal(err)
	}
	csr, key, _ := pki.NewCSR("sahte")
	req, _ := pki.ParseCSR(csr)
	_, crt, err := fake.Issue(req.PublicKey, platform.NewID(), pki.KindDevice, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, _ := tls.X509KeyPair(crt, key)
	bad := client{base: st.Gateway + "/agent/v1", http: gwClient(&pair)}
	if code, r := bad.do("POST", "/refresh", obj{}); code != 0 && code != 401 {
		t.Fatalf("sahte sertifika kabul edildi: %d %v", code, r)
	}

	// Gerçek otoriteden ama sunucu amaçlı sertifika da cihaz yerine geçemez.
	read := func(n string) []byte { b, _ := os.ReadFile(filepath.Join(st.Dir, "secrets", n)); return b }
	ca, err := pki.LoadCA(read("ca.pem"), read("ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	_, crt, _ = ca.Issue(req.PublicKey, platform.NewID(), pki.KindServer, nil, time.Hour)
	pair, _ = tls.X509KeyPair(crt, key)
	srv := client{base: st.Gateway + "/agent/v1", http: gwClient(&pair)}
	if code, _ := srv.do("POST", "/refresh", obj{}); code != 0 && code != 401 {
		t.Fatalf("sunucu sertifikası kabul edildi: %d", code)
	}
	// Süresi dolmuş cihaz sertifikası.
	_, crt, _ = ca.Issue(req.PublicKey, platform.NewID(), pki.KindDevice, nil, -time.Minute)
	pair, _ = tls.X509KeyPair(crt, key)
	old := client{base: st.Gateway + "/agent/v1", http: gwClient(&pair)}
	if code, _ := old.do("POST", "/refresh", obj{}); code != 0 && code != 401 {
		t.Fatalf("süresi dolmuş sertifika kabul edildi: %d", code)
	}
}

func TestEnrollmentCodeRules(t *testing.T) {
	s := site(t, "Kod")
	code := enrollCode(t, s, 1)
	if d, _, _ := tryEnroll(code, "A-"+platform.NewID()[30:], "linux"); d == nil {
		t.Fatal("ilk kullanım başarısız")
	}
	if _, c, _ := tryEnroll(code, "B-"+platform.NewID()[30:], "linux"); c != 403 {
		t.Fatalf("tek kullanımlık kod iki kez kullanıldı: %d", c)
	}
	code = enrollCode(t, s, 1)
	if _, err := st.Apps["identity"].DB.Exec(context.Background(), "UPDATE enrollment_tokens SET expires_at=now()-interval '1 second' WHERE code_hash=$1", platform.HashToken(strings.ReplaceAll(code, "-", ""))); err != nil {
		t.Fatal(err)
	}
	if _, c, _ := tryEnroll(code, "C-"+platform.NewID()[30:], "linux"); c != 403 {
		t.Fatalf("süresi dolmuş kod kabul edildi: %d", c)
	}
	// Eşzamanlı istekler sınırı aşamaz.
	code = enrollCode(t, s, 5)
	res := make(chan int, 20)
	for i := 0; i < 20; i++ {
		go func() { _, c, _ := tryEnroll(code, "R-"+platform.NewID()[24:], "linux"); res <- c }()
	}
	ok := 0
	for i := 0; i < 20; i++ {
		if <-res == 201 {
			ok++
		}
	}
	if ok != 5 {
		t.Fatalf("5 kullanımlık kodla %d cihaz kaydoldu", ok)
	}
}

func TestRetireRevokesCertificate(t *testing.T) {
	d := enroll(t, site(t, "Emekli"), "windows")
	d.refresh(t, nil)
	admin.ok(t, "POST", "/devices/"+d.id+"/retire", obj{})
	d.report(t, d.wait(t, "agent.decommission"), "done", nil) // son komut sertifika iptalinden önce ulaşır
	eventually(t, "iptal", func() bool { c, _ := d.do("POST", "/refresh", obj{}); return c == 401 })

	lost := enroll(t, site(t, "Kayip"), "windows")
	admin.ok(t, "POST", "/devices/"+lost.id+"/retire", obj{"revoke_now": true})
	eventually(t, "hemen iptal", func() bool { c, _ := lost.do("POST", "/refresh", obj{}); return c == 401 })
}

func TestCertificateRenewal(t *testing.T) {
	d := enroll(t, site(t, "Yenileme"), "linux")
	csr, key, _ := pki.NewCSR(d.host)
	r := d.ok(t, "POST", "/renew", obj{"csr_pem": string(csr)})
	d.fails(t, 403, "POST", "/renew", obj{"csr_pem": string(csr)}) // eski sertifikayla ikinci kez yenilenemez
	d.key = key
	d.use(str(r["certificate_pem"]))
	d.refresh(t, nil)
	c, _ := pki.ParseCert([]byte(str(r["certificate_pem"])))
	if c.Subject.CommonName != d.id || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("yenilenen sertifika kimliği değişti")
	}
}

func TestSiteScopeIsolation(t *testing.T) {
	izmir, bursa := site(t, "Izmir"), site(t, "Bursa")
	mine, other := enroll(t, izmir, "windows"), enroll(t, bursa, "windows")
	tech := user(t, "technician", "site", izmir)
	ds := tech.list(t, "/devices?limit=500")
	if ds.find("id", mine.id) == nil || ds.find("id", other.id) != nil {
		t.Fatal("şube teknisyeni yanlış cihazları görüyor")
	}
	tech.fails(t, 403, "GET", "/devices/"+other.id, nil)
	tech.fails(t, 403, "POST", "/devices/"+other.id+"/retire", obj{})
	tech.fails(t, 403, "POST", "/enrollments", obj{"site_id": bursa})
	tech.ok(t, "POST", "/enrollments", obj{"site_id": izmir})
	for _, s := range []string{"patch", "software", "remote", "edr"} {
		known(t, s, mine.id, other.id)
	}
	tech.fails(t, 403, "POST", "/patch-scans", obj{"target": obj{"type": "device", "ids": []string{other.id}}})
	tech.fails(t, 403, "POST", "/patch-scans", obj{"target": obj{"type": "site", "ids": []string{bursa}}})
	if r := tech.ok(t, "POST", "/patch-scans", obj{"target": obj{"type": "all"}}); r["target_count"].(float64) != 1 {
		t.Fatalf("'all' hedefi kapsamla sınırlanmadı: %v", r)
	}
	tech.fails(t, 403, "POST", "/remote/sessions", obj{"device_id": other.id})
	tech.fails(t, 403, "POST", "/users", obj{"email": "x@y.z"})
	tech.fails(t, 403, "GET", "/siem/incidents", nil)
	// Reddedilen işlem de denetim kaydına düşer.
	eventually(t, "ret kaydı", func() bool {
		return admin.list(t, "/audit-events?outcome=denied&action=endpoint.device.retire&limit=100").find("target_id", other.id) != nil
	})
}

func TestNoPrivilegeEscalation(t *testing.T) {
	// identity.manage yetkisi olan ama tam yetkili olmayan rol, yöneticilik dağıtamaz.
	r := admin.ok(t, "POST", "/roles", obj{"name": "ik-" + platform.NewID()[24:], "permissions": []string{"identity.manage", "identity.read"}})
	mail := "ik-" + platform.NewID()[24:] + "@kurum.local"
	admin.ok(t, "POST", "/users", obj{"email": mail, "display_name": "İK", "password": "parola-parola-1", "roles": []obj{{"role_id": r["id"], "scope_type": "global"}}})
	ik := login(mail, "parola-parola-1")
	ik.fails(t, 403, "POST", "/users", obj{"email": "kotu@kurum.local", "display_name": "x", "password": "parola-parola-1", "roles": []obj{{"role_id": role(t, "admin"), "scope_type": "global"}}})
	ik.fails(t, 403, "POST", "/roles", obj{"name": "kotu", "permissions": []string{"*"}})
	ik.fails(t, 403, "PATCH", "/users/"+meID(t, admin), obj{"password": "ele-gecirme-parolasi"})
}

func TestLoginProtections(t *testing.T) {
	c := newClient()
	c.fails(t, 401, "POST", "/auth/login", obj{"email": "admin@kurum.local", "password": "yanlis"})
	c.fails(t, 401, "POST", "/auth/login", obj{"email": "yok@kurum.local", "password": "yanlis"})
	c.fails(t, 401, "GET", "/devices", nil)
	c.token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
	c.fails(t, 401, "GET", "/devices", nil)

	// Hatalı kodda deneme sınırı ve aynı kodun yeniden kullanılamaması.
	mail := "mfa-" + platform.NewID()[24:] + "@kurum.local"
	admin.ok(t, "POST", "/users", obj{"email": mail, "display_name": "x", "password": "parola-parola-1", "roles": []obj{}})
	u := login(mail, "parola-parola-1")
	c = newClient()
	r := c.ok(t, "POST", "/auth/login", obj{"email": mail, "password": "parola-parola-1"})
	if r["secret"] != nil {
		t.Fatal("kayıtlı kullanıcıya MFA anahtarı yeniden gösterildi")
	}
	c.fails(t, 401, "POST", "/auth/mfa", obj{"challenge": r["challenge"], "code": identity.TOTPNow(u.secret)}) // az önce kullanılan kod
	for i := 0; i < 5; i++ {
		c.do("POST", "/auth/mfa", obj{"challenge": r["challenge"], "code": "000000"})
	}
	if _, x := c.do("POST", "/auth/mfa", obj{"challenge": r["challenge"], "code": "000000"}); !strings.Contains(str(x["detail"]), "süresi doldu") {
		t.Fatal("MFA deneme sınırı çalışmıyor:", x)
	}
	hit := false
	for i := 0; i < 12; i++ {
		code, _ := c.do("POST", "/auth/login", obj{"email": mail, "password": "yanlis"})
		hit = hit || code == 429
	}
	if !hit {
		t.Fatal("kaba kuvvet sınırı çalışmıyor")
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	mail := "ref-" + platform.NewID()[24:] + "@kurum.local"
	admin.ok(t, "POST", "/users", obj{"email": mail, "display_name": "x", "password": "parola-parola-1", "roles": []obj{}})
	u := login(mail, "parola-parola-1")
	req, _ := http.NewRequest("GET", st.API+"/api/v1/auth/refresh", nil)
	old := u.http.Jar.Cookies(req.URL)
	u.ok(t, "POST", "/auth/refresh", nil)
	if _, err := st.Apps["identity"].DB.Exec(context.Background(), "UPDATE sessions SET rotated_at=now()-interval '1 minute'"); err != nil {
		t.Fatal(err)
	}
	thief := newClient()
	thief.http.Jar.SetCookies(req.URL, old)
	thief.fails(t, 401, "POST", "/auth/refresh", nil)
	u.fails(t, 401, "POST", "/auth/refresh", nil) // çalınma belirtisinde oturumun tamamı kapanır
}

// Kural 5: denetim kaydı yazılamıyorsa işlem de gerçekleşmez.
func TestAuditIsFailClosed(t *testing.T) {
	db := st.Apps["endpoint-core"].DB
	ctx := context.Background()
	if _, err := db.Exec(ctx, "ALTER TABLE outbox RENAME TO outbox_x"); err != nil {
		t.Fatal(err)
	}
	name := "Denetimsiz " + platform.NewID()
	code, _ := admin.do("POST", "/sites", obj{"name": name, "type": "branch"})
	if _, err := db.Exec(ctx, "ALTER TABLE outbox_x RENAME TO outbox"); err != nil {
		t.Fatal(err)
	}
	if code != 500 {
		t.Fatalf("denetimsiz işlem kabul edildi: %d", code)
	}
	if admin.list(t, "/sites?limit=500").find("name", name) != nil {
		t.Fatal("denetim yazılamadığı hâlde şube oluştu")
	}
}

func TestAuditChainIsImmutable(t *testing.T) {
	id := site(t, "Zincir")
	eventually(t, "denetim", func() bool {
		return admin.list(t, "/audit-events?action=endpoint.site.create&limit=200").find("target_id", id) != nil
	})
	if v := admin.ok(t, "GET", "/audit-events/verify", nil); v["intact"] != true {
		t.Fatal(v)
	}
	db, ctx := st.Apps["audit"].DB, context.Background()
	if _, err := db.Exec(ctx, "UPDATE audit_events SET actor_email='baskasi'"); err == nil {
		t.Fatal("denetim kaydı değiştirilebildi")
	}
	if _, err := db.Exec(ctx, "DELETE FROM audit_events"); err == nil {
		t.Fatal("denetim kaydı silinebildi")
	}
	// Tetikleyiciyi aşan bir veritabanı yöneticisi bile zinciri bozduğunda fark edilir.
	tx, _ := db.Begin(ctx)
	defer tx.Rollback(ctx)
	_, _ = tx.Exec(ctx, "ALTER TABLE audit_events DISABLE TRIGGER audit_no_change")
	if _, err := tx.Exec(ctx, "UPDATE audit_events SET action='gizlendi' WHERE target_id=$1", id); err != nil {
		t.Fatal(err)
	}
	var broken int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE hash<>audit_hash(prev_hash,id,occurred_at,actor_id,action,outcome,target_id,details)").Scan(&broken); err != nil || broken != 1 {
		t.Fatalf("bozulan kayıt fark edilmedi: %d %v", broken, err)
	}
}

func TestIdempotencyKey(t *testing.T) {
	name := "Tekrar " + platform.NewID()
	post := func(n string) (int, string) {
		req, _ := http.NewRequest("POST", st.API+"/api/v1/sites", strings.NewReader(`{"name":"`+n+`","type":"branch"}`))
		req.Header.Set("Authorization", "Bearer "+admin.token)
		req.Header.Set("Idempotency-Key", name)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		return r.StatusCode, r.Header.Get("Idempotent-Replay")
	}
	if c, _ := post(name); c != 201 {
		t.Fatal(c)
	}
	if c, replay := post(name); c != 201 || replay != "true" {
		t.Fatal(c, replay)
	}
	if c, _ := post(name + "x"); c != 422 {
		t.Fatalf("farklı gövdeyle aynı anahtar kabul edildi: %d", c)
	}
}

func TestInternalEndpointsNotExposed(t *testing.T) {
	for _, p := range []string{"/../../internal/v1/crl", "/internal/v1/crl", "/bilinmeyen"} {
		if c, r := admin.do("GET", p, nil); c == 200 && r["crl"] != nil {
			t.Fatal("iç uç dışarı açık:", p)
		}
	}
	r, err := http.Get(st.Cfg["IDENTITY_URL"] + "/internal/v1/crl")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatalf("servis token'ı olmadan iç uç: %d", r.StatusCode)
	}
}
