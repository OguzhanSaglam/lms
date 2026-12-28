// Package e2e: bütün servisler birlikte çalışırken kabul kriterlerini sınar.
// LMS_TEST_PG ve LMS_TEST_REDIS tanımlı değilse atlanır.
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kurum/lms/internal/devstack"
	"github.com/kurum/lms/internal/pki"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/svc/identity"
)

var st *devstack.Stack
var admin *client

const adminPW = "cok-uzun-ilk-parola"

var webTLS, syslogTLS = pick(), pick()

func pick() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// remote doluysa testler süreç içi yığın yerine kurulmuş bir sisteme (Compose ya da Kubernetes) karşı çalışır; bkz. deployed_test.go.
var remote = os.Getenv("LMS_REMOTE_API")

func TestMain(m *testing.M) {
	if remote != "" {
		st = &devstack.Stack{API: remote, Gateway: os.Getenv("LMS_REMOTE_GATEWAY"), Dir: os.Getenv("LMS_REMOTE_DIR")}
		admin = login(os.Getenv("LMS_REMOTE_EMAIL"), os.Getenv("LMS_REMOTE_PASSWORD"))
		os.Exit(m.Run())
	}
	pg, rd := os.Getenv("LMS_TEST_PG"), os.Getenv("LMS_TEST_REDIS")
	if pg == "" || rd == "" {
		fmt.Println("LMS_TEST_PG / LMS_TEST_REDIS tanımlı değil: uçtan uca testler atlandı")
		os.Exit(0)
	}
	code := func() int {
		dir, err := os.MkdirTemp("", "lms-e2e")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		prefix := fmt.Sprintf("t%d_", os.Getpid())
		logf, _ := os.Create(filepath.Join(os.TempDir(), "lms-e2e.log"))
		defer logf.Close()
		ctx := context.Background()
		defer devstack.DropDatabases(ctx, pg, prefix)
		st, err = devstack.Start(ctx, devstack.Options{PG: pg, Redis: rd, Dir: dir, Prefix: prefix, Log: logf, Extra: map[string]string{
			"BOOTSTRAP_ADMIN_EMAIL": "admin@kurum.local", "BOOTSTRAP_ADMIN_PASSWORD": adminPW, "COOKIE_INSECURE": "true", "ALLOW_UNSCANNED_PACKAGES": "true", "ALLOW_HTTP_FEEDS": "true", "ALLOW_HTTP_WEBHOOK": "true",
			"WAVE_INTERVAL": "300ms", "CONTENT_INTERVAL": "300ms", "RETRY_BACKOFF": "10ms", "SLA_INTERVAL": "300ms", "PAM_TICK": "300ms", "POLL_TICK": "100ms", "RULE_RELOAD": "500ms", "SNAPSHOT_INTERVAL": "500ms", "CATALOG_CACHE": "1ms",
			"COLD_MAX_WAIT": "500ms", "COLD_MIN_BYTES": "1", "SYSLOG_ADDR": "127.0.0.1:0", "ADMIN_RATE_LIMIT": "100000", "PUBLIC_RATE_LIMIT": "100000", "LOGIN_LIMIT_IP": "100000", "ENROLL_RATE_LIMIT": "100000",
			"OIDC_ISSUER_URL": idp.URL, "OIDC_CLIENT_ID": "lms", "OIDC_CLIENT_SECRET": "x", "LDAP_ALLOW_PLAIN": "true", "OPENSEARCH_URL": ops.URL,
			"APNS_URL": apns.URL, "APNS_CA": apns.CA, "ANDROID_API_URL": goog.URL, "GOOGLE_TOKEN_URL": goog.URL + "/token", "MDM_TICK": "300ms", "MDM_ANDROID_SYNC": "400ms",
			"TLS_LISTEN_ADDR": webTLS, "SYSLOG_TLS_ADDR": syslogTLS}})
		if err != nil {
			fmt.Println("yığın başlatılamadı:", err, "log:", logf.Name())
			return 1
		}
		defer st.Close()
		admin = login("admin@kurum.local", adminPW)
		return m.Run()
	}()
	os.Exit(code)
}

type client struct {
	base, token string
	http        *http.Client
	secret      string
}

type obj = map[string]any

func (c *client) do(method, path string, in any) (int, obj) {
	var body io.Reader
	ct := "application/json"
	switch v := in.(type) {
	case nil:
	case *multi:
		body, ct = &v.b, v.ct
	case string:
		body, ct = strings.NewReader(v), "text/plain"
	default:
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Requested-With", "lms")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	r, err := c.http.Do(req)
	if err != nil {
		return 0, obj{"detail": err.Error()}
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	out := obj{}
	if err := json.Unmarshal(b, &out); err != nil {
		out["raw"] = string(b)
	}
	return r.StatusCode, out
}

type multi struct {
	b  bytes.Buffer
	ct string
}

func form(file []byte, name string, kv ...string) *multi {
	m := &multi{}
	w := multipart.NewWriter(&m.b)
	for i := 0; i+1 < len(kv); i += 2 {
		_ = w.WriteField(kv[i], kv[i+1])
	}
	f, _ := w.CreateFormFile("file", name)
	_, _ = f.Write(file)
	w.Close()
	m.ct = w.FormDataContentType()
	return m
}

func (c *client) ok(t testing.TB, method, path string, in any) obj {
	t.Helper()
	code, out := c.do(method, path, in)
	if code < 200 || code > 299 {
		t.Fatalf("%s %s: %d %v", method, path, code, out)
	}
	return out
}

func (c *client) fails(t testing.TB, want int, method, path string, in any) obj {
	t.Helper()
	code, out := c.do(method, path, in)
	if code != want {
		t.Fatalf("%s %s: %d beklendi, %d geldi: %v", method, path, want, code, out)
	}
	return out
}

func (o objList) find(k string, v any) obj {
	for _, x := range o {
		if x[k] == v {
			return x
		}
	}
	return nil
}

type objList []obj

func (c *client) list(t testing.TB, path string) objList {
	t.Helper()
	out := c.ok(t, "GET", path, nil)
	l := objList{}
	for _, x := range out["data"].([]any) {
		l = append(l, x.(obj))
	}
	return l
}

func str(v any) string { s, _ := v.(string); return s }

func newClient() *client {
	jar, _ := cookiejar.New(nil)
	c := &client{base: st.API + "/api/v1", http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	if remote != "" {
		c.http.Transport, c.http.Timeout = gwClient(nil).Transport, 3*time.Minute
	}
	return c
}

func login(email, pw string) *client {
	c := newClient()
	code, r := c.do("POST", "/auth/login", obj{"email": email, "password": pw})
	if code != 200 || r["enroll"] != true {
		panic(fmt.Sprint("giriş: ", code, r))
	}
	c.secret = str(r["secret"])
	code, r = c.do("POST", "/auth/mfa", obj{"challenge": r["challenge"], "code": identity.TOTPNow(c.secret)})
	if code != 200 {
		panic(fmt.Sprint("mfa: ", code, r))
	}
	c.token = str(r["access_token"])
	return c
}

func eventually(t testing.TB, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(20 * time.Second)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("zaman aşımı: %s", what)
		}
		time.Sleep(60 * time.Millisecond)
	}
}

func site(t testing.TB, name string) string {
	t.Helper()
	return str(admin.ok(t, "POST", "/sites", obj{"name": name + " " + platform.NewID()[24:], "type": "branch"})["id"])
}

// device, gerçek mTLS sertifikasıyla konuşan sahte agent'tır.
type device struct {
	client
	id, host string
	key      []byte
	cert     string
}

func gwClient(cert *tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	b, _ := os.ReadFile(filepath.Join(st.Dir, "secrets", "ca.pem"))
	pool.AppendCertsFromPEM(b)
	c := &tls.Config{RootCAs: pool}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: c, MaxIdleConnsPerHost: 4}}
}

func enrollCode(t testing.TB, siteID string, uses int) string {
	t.Helper()
	return str(admin.ok(t, "POST", "/enrollments", obj{"site_id": siteID, "max_uses": uses})["code"])
}

func tryEnroll(code, host, os string) (*device, int, obj) {
	csr, key, err := pki.NewCSR(host)
	if err != nil {
		panic(err)
	}
	c := client{base: st.Gateway, http: gwClient(nil)}
	st, r := c.do("POST", "/agent/v1/enroll", obj{"enrollment_code": code, "hostname": host, "serial_number": "SN-" + host, "os_info": obj{"type": os, "version": "11 24H2"}, "csr_pem": string(csr)})
	if st != 201 {
		return nil, st, r
	}
	d := &device{id: str(r["device_id"]), host: host, key: key, cert: str(r["certificate_pem"])}
	d.use(d.cert)
	return d, st, r
}

func (d *device) use(certPEM string) {
	crt, err := tls.X509KeyPair([]byte(certPEM), d.key)
	if err != nil {
		panic(err)
	}
	d.client = client{base: st.Gateway + "/agent/v1", http: gwClient(&crt)}
}

func enroll(t testing.TB, siteID, os string) *device {
	t.Helper()
	d, code, r := tryEnroll(enrollCode(t, siteID, 1), "PC-"+platform.NewID()[24:], os)
	if d == nil {
		t.Fatalf("kayıt: %d %v", code, r)
	}
	return d
}

func enrollN(t testing.TB, siteID, os string, n int) []*device {
	t.Helper()
	code := enrollCode(t, siteID, n)
	out := make([]*device, n)
	errc := make(chan error, n)
	sem := make(chan struct{}, 16)
	for i := range out {
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			d, c, r := tryEnroll(code, fmt.Sprintf("PC-%s-%03d", platform.NewID()[30:], i), os)
			out[i] = d
			if d == nil {
				errc <- fmt.Errorf("%d %v", c, r)
			} else {
				errc <- nil
			}
		}()
	}
	for range out {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func (d *device) refresh(t testing.TB, body obj) obj {
	t.Helper()
	if body == nil {
		body = obj{"agent_version": "1.0.0"}
	}
	return d.ok(t, "POST", "/refresh", body)
}

// tasks, cihazın bekleyen görevlerini çeker.
func (d *device) tasks(t testing.TB) objList {
	t.Helper()
	l := objList{}
	for _, x := range d.ok(t, "GET", "/tasks/pending", nil)["tasks"].([]any) {
		l = append(l, x.(obj))
	}
	return l
}

func (d *device) wait(t testing.TB, typ string) obj {
	t.Helper()
	var got obj
	eventually(t, d.host+" için "+typ+" görevi", func() bool { got = d.tasks(t).find("type", typ); return got != nil })
	return got
}

func (d *device) report(t testing.TB, task obj, state string, extra obj) {
	t.Helper()
	b := obj{"state": state}
	for k, v := range extra {
		b[k] = v
	}
	d.ok(t, "POST", "/tasks/"+str(task["id"])+"/status", b)
}

// known, cihazın verilen servisin izdüşümüne ulaşmasını bekler.
func known(t testing.TB, svc string, ids ...string) {
	t.Helper()
	eventually(t, svc+" cihaz izdüşümü", func() bool {
		var n int
		_ = st.Apps[svc].DB.QueryRow(context.Background(), "SELECT count(*) FROM device_refs WHERE device_id=ANY($1::uuid[])", ids).Scan(&n)
		return n == len(ids)
	})
}

func freePort(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}
