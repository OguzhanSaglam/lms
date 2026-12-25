package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/golang-jwt/jwt/v5"
)

// ---- Sahte kurumsal kimlik sağlayıcı (OIDC) ----

type fakeIDP struct {
	*httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]url.Values
	mail  string
	wrong string // boş değilse belirteç bu nonce ile verilir
}

var idp = newIDP()

func newIDP() *fakeIDP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIDP{key: k, codes: map[string]url.Values{}, mail: "oidc@kurum.local"}
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		js(w, obj{"issuer": f.URL, "authorization_endpoint": f.URL + "/auth", "token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		js(w, obj{"keys": []obj{{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		c := fmt.Sprint(time.Now().UnixNano())
		f.mu.Lock()
		f.codes[c] = r.URL.Query()
		f.mu.Unlock()
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?"+url.Values{"code": {c}, "state": {r.URL.Query().Get("state")}}.Encode(), 302)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		q, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		mail, nonce := f.mail, q.Get("nonce")
		if f.wrong != "" {
			nonce = f.wrong
		}
		f.mu.Unlock()
		h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(h[:]) != q.Get("code_challenge") {
			w.WriteHeader(400)
			return
		}
		t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": f.URL, "aud": q.Get("client_id"), "sub": "u-" + mail, "email": mail, "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		t.Header["kid"] = "k1"
		s, _ := t.SignedString(k)
		js(w, obj{"id_token": s, "access_token": "x", "token_type": "Bearer"})
	})
	f.Server = httptest.NewServer(mux)
	return f
}

func TestOIDCLogin(t *testing.T) {
	roles := admin.list(t, "/roles")
	admin.ok(t, "POST", "/users", obj{"email": "oidc@kurum.local", "display_name": "Kurumsal Kullanıcı", "roles": []obj{{"role_id": roles.find("name", "viewer")["id"], "scope_type": "global"}}})
	try := func() (*http.Client, int) {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if r.URL.Path == "/" {
				return http.ErrUseLastResponse
			}
			return nil
		}}
		r, err := c.Get(st.API + "/api/v1/auth/oidc/start")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return c, r.StatusCode
	}
	c, code := try()
	if code != 302 {
		t.Fatal("kurumsal giriş tamamlanmadı", code)
	}
	req, _ := http.NewRequest("POST", st.API+"/api/v1/auth/refresh", nil)
	req.Header.Set("X-Requested-With", "lms")
	r, err := c.Do(req)
	if err != nil || r.StatusCode != 200 {
		t.Fatal("oturum açılmadı", err, r.StatusCode)
	}
	r.Body.Close()
	idp.mu.Lock()
	idp.mail = "yabanci@kurum.local"
	idp.mu.Unlock()
	if _, code := try(); code != 403 {
		t.Fatal("tanımsız hesap girebildi", code)
	}
	idp.mu.Lock()
	idp.mail, idp.wrong = "oidc@kurum.local", "baska-nonce"
	idp.mu.Unlock()
	if _, code := try(); code != 401 {
		t.Fatal("yanlış nonce kabul edildi", code)
	}
	idp.mu.Lock()
	idp.wrong = ""
	idp.mu.Unlock()
	// state çerezi olmayan geri dönüş (giriş CSRF'i) reddedilir
	r, _ = http.Get(st.API + "/api/v1/auth/oidc/callback?code=x&state=y")
	if r.StatusCode != 401 {
		t.Fatal(r.StatusCode)
	}
	r.Body.Close()
}

// ---- Gerçek OpenLDAP sunucusu ----

func startLDAP(t *testing.T) (string, func(ldif string)) {
	if _, err := exec.LookPath("slapd"); err != nil {
		t.Skip("slapd yok")
	}
	d := t.TempDir()
	_ = os.Mkdir(filepath.Join(d, "db"), 0o700)
	conf := fmt.Sprintf(`include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
attributetype ( 1.2.840.113556.1.4.8 NAME 'userAccountControl' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )
objectclass ( 1.3.6.1.4.1.99999.1 NAME 'adUser' AUXILIARY MAY userAccountControl )
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile %[1]s/pid
database mdb
suffix "dc=kurum,dc=local"
rootdn "cn=servis,dc=kurum,dc=local"
rootpw servis-parolasi
directory %[1]s/db
`, d)
	cf := filepath.Join(d, "slapd.conf")
	_ = os.WriteFile(cf, []byte(conf), 0o600)
	u := "ldap://127.0.0.1:" + freePort(t)
	c := exec.Command("slapd", "-f", cf, "-h", u, "-d", "0")
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	mod := func(ldif string) {
		t.Helper()
		var out []byte
		var err error
		for range 30 {
			x := exec.Command("ldapmodify", "-a", "-x", "-H", u, "-D", "cn=servis,dc=kurum,dc=local", "-w", "servis-parolasi")
			x.Stdin = strings.NewReader(ldif)
			if out, err = x.CombinedOutput(); err == nil {
				return
			}
			if !strings.Contains(string(out), "contact") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("ldif: %s", out)
	}
	return u, mod
}

func TestLDAPSyncAndLogin(t *testing.T) {
	u, mod := startLDAP(t)
	person := func(uid, pw string) string {
		return fmt.Sprintf("dn: uid=%[1]s,ou=personel,dc=kurum,dc=local\nobjectClass: inetOrgPerson\nobjectClass: adUser\nuid: %[1]s\ncn: %[1]s\nsn: %[1]s\ndisplayName: Çalışan %[1]s\nmail: %[1]s@Kurum.Local\nuserAccountControl: 512\nuserPassword: %[2]s\n\n", uid, pw)
	}
	mod("dn: dc=kurum,dc=local\nobjectClass: dcObject\nobjectClass: organization\no: Kurum\ndc: kurum\n\ndn: ou=personel,dc=kurum,dc=local\nobjectClass: organizationalUnit\nou: personel\n\n" + person("ayse", "Ayse-Parola-1") + person("mehmet", "Mehmet-Parola-1"))
	role := admin.list(t, "/roles").find("name", "helpdesk")["id"]
	src := str(admin.ok(t, "POST", "/sync-sources", obj{"name": "AD", "role_id": role, "config": obj{"url": u, "bind_dn": "cn=servis,dc=kurum,dc=local", "bind_password": "servis-parolasi", "base_dn": "ou=personel,dc=kurum,dc=local", "filter": "(objectClass=inetOrgPerson)"}})["id"])
	if r := admin.ok(t, "POST", "/sync-sources/"+src+"/run", nil); r["synced"].(float64) != 2 {
		t.Fatal(r)
	}
	if b, _ := json.Marshal(admin.ok(t, "GET", "/sync-sources", nil)); bytes.Contains(b, []byte("servis-parolasi")) {
		t.Fatal("servis hesabı parolası API'den okunabiliyor")
	}
	ay := login("ayse@kurum.local", "Ayse-Parola-1")
	if ay.token == "" {
		t.Fatal("dizin parolasıyla girilemedi")
	}
	ay.ok(t, "GET", "/tickets", nil)
	c := newClient()
	for _, pw := range []string{"yanlis-parola-1", ""} { // boş parola LDAP'ta anonim bağlanmaya dönüşmemeli
		if code, _ := c.do("POST", "/auth/login", obj{"email": "mehmet@kurum.local", "password": pw}); code < 400 {
			t.Fatal("yanlış parola kabul edildi", pw)
		}
	}
	// Dizinde kapatılan ve silinen kullanıcının erişimi hemen biter.
	mod("dn: uid=ayse,ou=personel,dc=kurum,dc=local\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 514\n\ndn: uid=mehmet,ou=personel,dc=kurum,dc=local\nchangetype: delete\n\n")
	admin.ok(t, "POST", "/sync-sources/"+src+"/run", nil)
	for _, m := range []string{"ayse", "mehmet"} {
		if x := admin.list(t, "/users?search="+m+"@kurum.local"); len(x) != 1 || x[0]["status"] != "disabled" {
			t.Fatal(m, x)
		}
	}
	eventually(t, "token reddi", func() bool { code, _ := ay.do("GET", "/tickets", nil); return code == 401 || code == 403 })
	if code, _ := c.do("POST", "/auth/login", obj{"email": "ayse@kurum.local", "password": "Ayse-Parola-1"}); code < 400 {
		t.Fatal("kapatılan kullanıcı girebildi")
	}
}

// ---- OpenSearch protokolü (taklit sunucu) ----

type fakeOS struct {
	*httptest.Server
	mu     sync.Mutex
	docs   map[string]obj
	reject int // sıradaki kaç toplu istek 503 dönecek
	tpl    bool
}

var ops = newOS()

func newOS() *fakeOS {
	f := &fakeOS{docs: map[string]obj{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/_index_template/"):
			f.tpl = true
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		case strings.HasPrefix(r.URL.Path, "/_cat/"):
			_, _ = w.Write([]byte("[]"))
		case r.URL.Path == "/_bulk":
			if f.reject > 0 {
				f.reject--
				w.WriteHeader(503)
				return
			}
			sc := bufio.NewScanner(r.Body)
			sc.Buffer(nil, 4<<20)
			items, bad := []obj{}, false
			for sc.Scan() {
				var m struct {
					Index struct {
						ID string `json:"_id"`
					}
				}
				_ = json.Unmarshal(sc.Bytes(), &m)
				sc.Scan()
				var d obj
				_ = json.Unmarshal(sc.Bytes(), &d)
				if strings.Contains(str(d["message"]), "INDEKSLENEMEZ") {
					items, bad = append(items, obj{"index": obj{"status": 400, "error": obj{"type": "mapper_parsing_exception"}}}), true
					continue
				}
				f.docs[m.Index.ID] = d
				items = append(items, obj{"index": obj{"status": 201}})
			}
			_ = json.NewEncoder(w).Encode(obj{"errors": bad, "items": items})
		default: // _search
			hits := []obj{}
			var q struct {
				Query struct {
					Bool struct {
						Filter []struct {
							QS struct{ Query string } `json:"query_string"`
						}
					}
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			want := ""
			for _, x := range q.Query.Bool.Filter {
				want += x.QS.Query
			}
			for _, d := range f.docs {
				if strings.Contains(str(d["message"]), want) {
					hits = append(hits, obj{"_source": d, "sort": []any{1, "x"}})
				}
			}
			_ = json.NewEncoder(w).Encode(obj{"hits": obj{"total": obj{"value": len(hits)}, "hits": hits}})
		}
	}))
	return f
}

// Log deposu kapalıyken gelen kayıt kaybolmaz; indekslenemeyen kayıt ölü mektup kuyruğuna gider.
func TestLogsIndexedAfterOutage(t *testing.T) {
	ops.mu.Lock()
	ops.reject = 3
	ops.mu.Unlock()
	tok := str(admin.ok(t, "POST", "/siem/sources", obj{"name": "os-" + t.Name()})["token"])
	req, _ := http.NewRequest("POST", st.API+"/api/v1/siem/ingest", strings.NewReader("KESINTI-SIRASINDA user=ali src=10.1.1.1\nINDEKSLENEMEZ kayit\n"))
	req.Header.Set("Authorization", "Bearer "+tok)
	r, err := http.DefaultClient.Do(req)
	if err != nil || r.StatusCode != 202 {
		t.Fatal(err, r)
	}
	r.Body.Close()
	eventually(t, "arama sonucu", func() bool {
		code, x := admin.do("POST", "/siem/search", obj{"q": "KESINTI-SIRASINDA", "minutes": 60})
		return code == 200 && x["total"].(float64) == 1
	})
	if !ops.tpl {
		t.Fatal("indeks şablonu kurulmadı")
	}
}

// docs/07 §4: 30 eşzamanlı uzak oturum; her oturumun kareleri yalnızca kendi yöneticisine gider.
func TestThirtyConcurrentRemoteSessions(t *testing.T) {
	s := site(t, "Otuz oturum")
	ds := enrollN(t, s, "windows", 30)
	ids := []string{}
	for _, d := range ds {
		ids = append(ids, d.id)
	}
	known(t, "remote", ids...)
	known(t, "pam", ids...)
	frame := bytes.Repeat([]byte{0xAB}, 60_000) // ~60 KB JPEG kare
	const frames = 40
	var wg sync.WaitGroup
	errs := make(chan error, 60)
	t0 := time.Now()
	for i, d := range ds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			code, ses := admin.do("POST", "/remote/sessions", obj{"device_id": d.id, "reason": "yük"})
			if code != 201 {
				errs <- fmt.Errorf("oturum %d: %v", code, ses)
				return
			}
			id := str(ses["id"])
			adm := dialWS(t, http.DefaultClient, st.API+"/api/v1/remote/sessions/"+id+"/ws")
			defer adm.CloseNow()
			adm.SetReadLimit(1 << 20)
			send(t, adm, obj{"token": admin.token})
			if _, _, err := adm.Read(ctx); err != nil {
				errs <- err
				return
			}
			ag := dialWS(t, d.http, d.base+"/remote/"+id)
			defer ag.CloseNow()
			send(t, ag, obj{"type": "consent", "granted": true, "user": "u"})
			got := 0
			mark := byte(i)
			go func() {
				time.Sleep(300 * time.Millisecond)
				for range frames {
					f := append([]byte{mark}, frame...)
					if ag.Write(ctx, websocket.MessageBinary, f) != nil {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
			for got < frames*8/10 { // canlı görüntüde yavaş istemciye kare atlanabilir
				typ, b, err := adm.Read(ctx)
				if err != nil {
					errs <- fmt.Errorf("oturum %d, %d kare: %w", i, got, err)
					return
				}
				if typ == websocket.MessageBinary {
					if b[0] != mark {
						errs <- fmt.Errorf("oturum %d başka oturumun karesini aldı", i)
						return
					}
					got++
				}
			}
			admin.do("DELETE", "/remote/sessions/"+id, nil)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	t.Logf("30 oturum, oturum başına saniyede 10 kare: %.1f sn", time.Since(t0).Seconds())
}

func TestConsoleHTTPSAndSyslogTLS(t *testing.T) {
	r, err := gwClient(nil).Get("https://" + webTLS + "/api/v1/auth/config")
	if err != nil || r.StatusCode != 200 || r.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal(err, r)
	}
	r.Body.Close()
	ca, _ := os.ReadFile(filepath.Join(st.Dir, "secrets", "ca.pem"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	c, err := tls.Dial("tcp", syslogTLS, &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	msg := "<38>1 2026-12-25T11:59:58Z web01 app 1 - - TLS-SYSLOG-KAYDI"
	_, _ = fmt.Fprintf(c, "%d %s", len(msg), msg)
	c.Close()
	eventually(t, "TLS syslog kaydı", func() bool {
		_, x := admin.do("POST", "/siem/search", obj{"q": "TLS-SYSLOG-KAYDI", "minutes": 60})
		return x["total"] == float64(1)
	})
}
