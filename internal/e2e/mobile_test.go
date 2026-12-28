package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto"

	"github.com/kurum/lms/internal/platform"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
	"gopkg.in/yaml.v3"
)

// Telefon bağlayıcıları, benzetilmiş iPhone ve benzetilmiş Google hizmetiyle sınanır. Gönderilen her komut, profil ve
// politika, Apple'ın (github.com/apple/device-management) ve Google'ın (Android Management API keşif belgesi) yayımladığı
// resmi tanımlara göre denetlenir. Tanımların yolu LMS_REF_DIR ile verilir; yoksa yalnızca bu denetim atlanır.

var refDir = os.Getenv("LMS_REF_DIR")

// ---- Apple tanımları ----

type key struct {
	Key      string `yaml:"key"`
	Type     string `yaml:"type"`
	Presence string `yaml:"presence"`
	Range    []any  `yaml:"rangelist"`
	Sub      []key  `yaml:"subkeys"`
}

type appleDef struct {
	Payload struct {
		Request string `yaml:"requesttype"`
		Type    string `yaml:"payloadtype"`
	} `yaml:"payload"`
	Keys []key `yaml:"payloadkeys"`
}

func appleDefs(t testing.TB, dir string) map[string]appleDef {
	t.Helper()
	out := map[string]appleDef{}
	if refDir == "" {
		return out
	}
	fs, _ := filepath.Glob(filepath.Join(refDir, "apple", "mdm", dir, "*.yaml"))
	for _, f := range fs {
		b, _ := os.ReadFile(f)
		var d appleDef
		if yaml.Unmarshal(b, &d) != nil {
			continue // kendine başvuran birkaç tanım okunamaz; kullanılmıyorlar (kullanılsa aşağıda "tanımda yok" hatası verir)
		}
		out[d.Payload.Request+d.Payload.Type] = d
	}
	if len(out) == 0 {
		t.Fatal("Apple tanımları bulunamadı: " + refDir)
	}
	return out
}

func checkKeys(path string, ks []key, m map[string]any, common map[string]bool) (bad []string) {
	known := map[string]key{}
	anyKey := false
	for _, k := range ks {
		known[k.Key] = k
		anyKey = anyKey || k.Key == "ANY"
		if _, ok := m[k.Key]; !ok && k.Presence == "required" {
			bad = append(bad, path+"."+k.Key+" zorunlu ama yok")
		}
	}
	for n, v := range m {
		k, ok := known[n]
		if !ok {
			if !common[n] && !anyKey {
				bad = append(bad, path+"."+n+" Apple tanımında yok")
			}
			continue
		}
		want := strings.Trim(k.Type, "<>")
		got := "?"
		switch x := v.(type) {
		case string:
			got = "string"
		case bool:
			got = "boolean"
		case uint64, int64, int, float64:
			got = "integer"
		case []byte:
			got = "data"
		case map[string]any:
			got = "dictionary"
			if len(k.Sub) > 0 {
				bad = append(bad, checkKeys(path+"."+n, k.Sub, x, nil)...)
			}
		case []any:
			got = "array"
			if len(k.Sub) == 1 && strings.Contains(k.Sub[0].Type, "dictionary") {
				for i, e := range x {
					if em, ok := e.(map[string]any); ok {
						bad = append(bad, checkKeys(fmt.Sprintf("%s.%s[%d]", path, n, i), k.Sub[0].Sub, em, nil)...)
					}
				}
			}
		}
		if want != got && want != "any" && !(want == "real" && got == "integer") && !(want == "date" && got == "?") {
			bad = append(bad, fmt.Sprintf("%s.%s %s olmalı, %s", path, n, want, got))
		}
		if len(k.Range) > 0 && got != "array" && got != "dictionary" {
			hit := false
			for _, r := range k.Range {
				hit = hit || fmt.Sprint(r) == fmt.Sprint(v)
			}
			if !hit {
				bad = append(bad, fmt.Sprintf("%s.%s: %v izin verilen değerlerden değil %v", path, n, v, k.Range))
			}
		}
	}
	return
}

var commonKeys = map[string]bool{"PayloadType": true, "PayloadVersion": true, "PayloadIdentifier": true, "PayloadUUID": true, "PayloadDisplayName": true, "PayloadOrganization": true, "PayloadDescription": true}

func checkAppleProfile(t testing.TB, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := plist.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	defs := appleDefs(t, "profiles")
	for _, x := range m["PayloadContent"].([]any) {
		d := x.(map[string]any)
		typ := d["PayloadType"].(string)
		for k := range commonKeys {
			if d[k] == nil && k != "PayloadDescription" {
				t.Errorf("%s: %s yok", typ, k)
			}
		}
		if refDir == "" {
			continue
		}
		def, ok := defs[typ]
		if !ok {
			t.Errorf("%s Apple tanımlarında yok", typ)
			continue
		}
		for _, e := range checkKeys(typ, def.Keys, d, commonKeys) {
			t.Error(e)
		}
	}
	return m
}

// ---- Benzetilmiş APNs ----

type fakeAPNs struct {
	URL, CA string
	mu      sync.Mutex
	got     []string // token|magic|topic
	gone    map[string]bool
}

var apns = newAPNs()

func newAPNs() *fakeAPNs {
	f := &fakeAPNs{gone: map[string]bool{}}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(code int, reason string) {
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"reason":%q}`, reason)
		}
		tok := strings.TrimPrefix(r.URL.Path, "/3/device/")
		switch {
		case r.ProtoMajor != 2:
			fail(400, "HTTP/2 gerekli")
		case len(r.TLS.PeerCertificates) == 0:
			fail(403, "MissingProviderToken")
		case r.Header.Get("apns-push-type") != "mdm":
			fail(400, "InvalidPushType")
		case !strings.Contains(fmt.Sprint(r.TLS.PeerCertificates[0].Subject.Names), r.Header.Get("apns-topic")):
			fail(400, "BadTopic")
		default:
			var b map[string]string
			if json.NewDecoder(r.Body).Decode(&b) != nil || b["mdm"] == "" || len(b) != 1 {
				fail(400, "BadPayload")
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.gone[tok] {
				fail(410, "Unregistered")
				return
			}
			f.got = append(f.got, tok+"|"+b["mdm"]+"|"+r.Header.Get("apns-topic"))
		}
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	s.EnableHTTP2 = true
	s.StartTLS()
	f.URL, f.CA = s.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	return f
}

func (f *fakeAPNs) count(token string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, x := range f.got {
		if strings.HasPrefix(x, token+"|") {
			n++
		}
	}
	return n
}

const pushTopic = "com.apple.mgmt.External.11111111-2222-3333-4444-555555555555"

// pushCert, istekten Apple'ın vereceğine benzer bir MDM Push sertifikası üretir.
func pushCert(t testing.TB, csrPEM, topic string) string {
	t.Helper()
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := rsa.GenerateKey(rand.Reader, 2048)
	tm := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Subject: pkix.Name{CommonName: "APSP:sinama", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}}}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, csr.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

var appleOnce sync.Once

func setupApple(t testing.TB) {
	appleOnce.Do(func() {
		admin.fails(t, 422, "PUT", "/mdm/apple", obj{"certificate_pem": "bozuk"})
		csr := str(admin.ok(t, "POST", "/mdm/apple/csr", obj{})["csr_pem"])
		if r := admin.fails(t, 422, "PUT", "/mdm/apple", obj{"certificate_pem": pushCert(t, csr, "com.baska.konu")}); !strings.Contains(fmt.Sprint(r), "Push") {
			t.Fatal(r)
		}
		if r := admin.ok(t, "PUT", "/mdm/apple", obj{"certificate_pem": pushCert(t, csr, pushTopic)}); r["topic"] != pushTopic {
			t.Fatal(r)
		}
	})
}

// ---- Benzetilmiş iPhone ----

type iPhone struct {
	t              testing.TB
	udid           string
	token          []byte
	key            *rsa.PrivateKey
	cert           *x509.Certificate
	checkin, serve string
	topic          string
	hc             *http.Client
}

// installProfile, kayıt profilini işler: SCEP ile kimlik alır.
func (ph *iPhone) installProfile(b []byte) {
	t := ph.t
	t.Helper()
	if p7, err := pkcs7.Parse(b); err == nil { // imzalı profil
		if p7.Verify() != nil {
			t.Fatal("profil imzası geçersiz")
		}
		b = p7.Content
	}
	m := checkAppleProfile(t, b)
	var sc, md map[string]any
	for _, x := range m["PayloadContent"].([]any) {
		switch d := x.(map[string]any); d["PayloadType"] {
		case "com.apple.security.scep":
			sc = d
		case "com.apple.mdm":
			md = d
		}
	}
	if md["IdentityCertificateUUID"] != sc["PayloadUUID"] || md["SignMessage"] != true {
		t.Fatal("MDM yükü SCEP kimliğine bağlı değil")
	}
	c := sc["PayloadContent"].(map[string]any)
	get := func(op string) []byte {
		r, err := ph.hc.Get(str(c["URL"]) + "?operation=" + op)
		if err != nil || r.StatusCode != 200 {
			t.Fatal(op, err, r)
		}
		defer r.Body.Close()
		o, _ := io.ReadAll(r.Body)
		return o
	}
	if caps := string(get("GetCACaps")); !strings.Contains(caps, "SHA-256") || !strings.Contains(caps, "POSTPKIOperation") {
		t.Fatal(caps)
	}
	ca, err := x509.ParseCertificate(get("GetCACert"))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	enroll := func(challenge string) (*x509.Certificate, scep.PKIStatus) {
		der, err := scepCSR(k, challenge)
		if err != nil {
			t.Fatal(err)
		}
		csr, _ := x509.ParseCertificateRequest(der)
		tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: csr.Subject, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
		selfDER, _ := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
		self, _ := x509.ParseCertificate(selfDER)
		msg, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{ca}, SignerKey: k, SignerCert: self})
		if err != nil {
			t.Fatal(err)
		}
		r, err := ph.hc.Post(str(c["URL"])+"?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(msg.Raw))
		if err != nil || r.StatusCode != 200 {
			t.Fatal("SCEP", err, r)
		}
		defer r.Body.Close()
		o, _ := io.ReadAll(r.Body)
		rep, err := scep.ParsePKIMessage(o, scep.WithCACerts([]*x509.Certificate{ca}))
		if err != nil {
			t.Fatal(err)
		}
		if rep.PKIStatus != scep.SUCCESS {
			return nil, rep.PKIStatus
		}
		if err := rep.DecryptPKIEnvelope(self, k); err != nil {
			t.Fatal(err)
		}
		return rep.CertRepMessage.Certificate, rep.PKIStatus
	}
	if crt, _ := enroll("yanlis-anahtar"); crt != nil {
		t.Fatal("yanlış kayıt anahtarına sertifika verildi")
	}
	crt, st := enroll(str(c["Challenge"]))
	if crt == nil {
		t.Fatal("SCEP reddedildi", st)
	}
	ph.key, ph.cert, ph.checkin, ph.serve, ph.topic = k, crt, str(md["CheckInURL"]), str(md["ServerURL"]), str(md["Topic"])
}

func scepCSR(k *rsa.PrivateKey, challenge string) ([]byte, error) {
	return x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: "iPhone"}, SignatureAlgorithm: x509.SHA256WithRSA}, ChallengePassword: challenge}, k)
}

func (ph *iPhone) put(u string, body map[string]any, sign bool) (int, []byte) {
	b, err := plist.Marshal(body)
	if err != nil {
		ph.t.Fatal(err)
	}
	req, _ := http.NewRequest("PUT", u, bytes.NewReader(b))
	if sign {
		sd, _ := pkcs7.NewSignedData(b)
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if err := sd.AddSigner(ph.cert, ph.key, pkcs7.SignerInfoConfig{}); err != nil {
			ph.t.Fatal(err)
		}
		sd.Detach()
		sig, _ := sd.Finish()
		req.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(sig))
	}
	r, err := ph.hc.Do(req)
	if err != nil {
		ph.t.Fatal(err)
	}
	defer r.Body.Close()
	o, _ := io.ReadAll(r.Body)
	return r.StatusCode, o
}

func (ph *iPhone) enroll() {
	ph.t.Helper()
	for _, m := range []map[string]any{
		{"MessageType": "Authenticate", "Topic": ph.topic, "UDID": ph.udid, "OSVersion": "26.2", "ProductName": "iPhone17,1", "SerialNumber": "F" + ph.udid[:8], "BuildVersion": "23C55"},
		{"MessageType": "TokenUpdate", "Topic": ph.topic, "UDID": ph.udid, "Token": ph.token, "PushMagic": "sihir-" + ph.udid[:4], "UnlockToken": []byte("kilit-anahtari"), "AwaitingConfiguration": false},
	} {
		if code, b := ph.put(ph.checkin, m, true); code != 200 {
			ph.t.Fatalf("%v: %d %s", m["MessageType"], code, b)
		}
	}
}

// report, durumu bildirir ve sıradaki komutu alır; komut Apple tanımına göre denetlenir.
func (ph *iPhone) report(m map[string]any) (uuid string, cmd map[string]any) {
	ph.t.Helper()
	m["UDID"] = ph.udid
	code, b := ph.put(ph.serve, m, true)
	if code != 200 {
		ph.t.Fatalf("%v: %d %s", m, code, b)
	}
	if len(b) == 0 {
		return "", nil
	}
	var x struct {
		UUID    string         `plist:"CommandUUID"`
		Command map[string]any `plist:"Command"`
	}
	if err := plist.Unmarshal(b, &x); err != nil {
		ph.t.Fatal(err)
	}
	if refDir != "" {
		typ := str(x.Command["RequestType"])
		d, ok := appleDefs(ph.t, "commands")[typ]
		if !ok {
			ph.t.Fatalf("%s Apple'ın komut listesinde yok", typ)
		}
		body := map[string]any{}
		for k, v := range x.Command {
			if k != "RequestType" {
				body[k] = v
			}
		}
		for _, e := range checkKeys(typ, d.Keys, body, nil) {
			ph.t.Error(e)
		}
	}
	return x.UUID, x.Command
}

func (ph *iPhone) idle() (string, map[string]any) { return ph.report(map[string]any{"Status": "Idle"}) }
func (ph *iPhone) ack(uuid string, extra map[string]any) (string, map[string]any) {
	m := map[string]any{"Status": "Acknowledged", "CommandUUID": uuid}
	for k, v := range extra {
		m[k] = v
	}
	return ph.report(m)
}

func newPhone(t testing.TB) (*iPhone, string) {
	t.Helper()
	d := admin.ok(t, "POST", "/mdm/devices", obj{"name": "iPhone " + platform.NewID()[24:], "platform": "ios", "site_id": site(t, "Apple"), "user_email": "elif@kurum.local"})
	if d["connector"] != "apple" || !strings.HasPrefix(str(d["qr_png"]), "data:image/png;base64,") {
		t.Fatal(d)
	}
	ph := &iPhone{t: t, udid: strings.ToUpper(platform.NewID()), token: make([]byte, 32), hc: &http.Client{Timeout: 20 * time.Second}}
	_, _ = rand.Read(ph.token)
	r, err := ph.hc.Get(str(d["enrollment_url"]))
	if err != nil || r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatal(err, r)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	ph.installProfile(b)
	return ph, str(d["id"])
}

func mdev(t testing.TB, id string) obj {
	t.Helper()
	x := admin.list(t, "/mdm/devices?limit=200").find("id", id)
	if x == nil {
		t.Fatal("mobil cihaz yok")
	}
	return x
}

func mcmd(t testing.TB, id string, body obj) obj {
	t.Helper()
	body["device_id"] = id
	return admin.ok(t, "POST", "/mdm/commands", body)
}

func cmdState(t testing.TB, id any) obj {
	t.Helper()
	return admin.list(t, "/mdm/commands?limit=200").find("id", id)
}

func TestAppleMDM(t *testing.T) {
	setupApple(t)
	ph, id := newPhone(t)
	if x := mdev(t, id); x["status"] != "pending" {
		t.Fatal(x)
	}
	// İmzasız ve başkasının sertifikasıyla imzalı istek reddedilir.
	m := map[string]any{"MessageType": "Authenticate", "UDID": ph.udid, "Topic": ph.topic}
	if code, _ := ph.put(ph.checkin, m, false); code != 401 {
		t.Fatal("imzasız istek", code)
	}
	good := ph.cert
	tm := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: good.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tm, tm, &ph.key.PublicKey, ph.key)
	ph.cert, _ = x509.ParseCertificate(der)
	if code, _ := ph.put(ph.checkin, m, true); code != 401 {
		t.Fatal("sahte sertifika", code)
	}
	ph.cert = good

	ph.enroll()
	x := mdev(t, id)
	if x["status"] != "enrolled" || x["model"] != "iPhone17,1" || x["os_version"] != "26.2" {
		t.Fatal(x)
	}
	tok := hex.EncodeToString(ph.token)
	eventually(t, "APNs bildirimi", func() bool { return apns.count(tok) > 0 })
	u, c := ph.idle()
	if c["RequestType"] != "DeviceInformation" {
		t.Fatal(c)
	}
	u, c = ph.ack(u, map[string]any{"QueryResponses": map[string]any{"OSVersion": "26.3", "ModelName": "iPhone 17 Pro", "SerialNumber": "F2LXYZ", "IsSupervised": true, "BatteryLevel": 0.8}})
	if c["RequestType"] != "SecurityInfo" {
		t.Fatal(c)
	}
	if u, c = ph.ack(u, map[string]any{"SecurityInfo": map[string]any{"PasscodePresent": false, "PasscodeCompliant": false, "HardwareEncryptionCaps": 3}}); c != nil {
		t.Fatal("beklenmeyen komut", u, c)
	}
	if x = mdev(t, id); x["model"] != "iPhone 17 Pro" || x["compliant"] != false {
		t.Fatal(x)
	}

	// Dört profil türü de Apple tanımlarına uyar.
	suf := platform.NewID()[24:]
	admin.fails(t, 422, "POST", "/mdm/profiles", obj{"name": "Bozuk " + suf, "type": "wifi", "payload": obj{"sssid": "x"}})
	var profs []obj
	for typ, pl := range map[string]obj{"wifi": {"ssid": "Kurum", "password": "gizli-parola", "security": "wpa3"}, "vpn": {"server": "vpn.kurum.local", "shared_secret": "sir", "local_id": "lms"}, "email": {"host": "posta.kurum.local"}, "restrictions": {"passcode_min_length": 6, "max_failed_attempts": 10, "auto_lock_minutes": 5, "block_camera": true, "block_screenshots": true}} {
		profs = append(profs, admin.ok(t, "POST", "/mdm/profiles", obj{"name": typ + " " + suf, "type": typ, "payload": pl}))
	}
	n := apns.count(tok)
	var cs []obj
	for _, p := range profs {
		cs = append(cs, mcmd(t, id, obj{"type": "install_profile", "ref_id": p["id"]}))
	}
	eventually(t, "yeni komut için bildirim", func() bool { return apns.count(tok) > n })
	u, c = ph.idle()
	seen := map[string]bool{}
	for i := range profs {
		if c["RequestType"] != "InstallProfile" {
			t.Fatal(c)
		}
		b := c["Payload"].([]byte)
		pm := checkAppleProfile(t, b)
		if !strings.HasPrefix(str(pm["PayloadIdentifier"]), "local.kurum.lms.profile.") || pm["PayloadType"] != "Configuration" {
			t.Fatal(pm)
		}
		for _, p := range pm["PayloadContent"].([]any) {
			seen[str(p.(map[string]any)["PayloadType"])] = true
			if e := p.(map[string]any)["EmailAddress"]; e != nil && e != "elif@kurum.local" {
				t.Fatal("e-posta profiline cihaz kullanıcısı yazılmadı", e)
			}
		}
		if i == 0 { // "şimdi değil": aynı bağlantıda yinelenmez, sonraki bağlantıda yeniden gelir
			first := u
			u, c = ph.report(map[string]any{"Status": "NotNow", "CommandUUID": u})
			if u == first {
				t.Fatal("ertelenen komut hemen yinelendi")
			}
			continue
		}
		if i == len(profs)-1 {
			break
		}
		u, c = ph.ack(u, nil)
	}
	if u, c = ph.ack(u, nil); c != nil {
		t.Fatal("ertelenen komut aynı bağlantıda geldi")
	}
	if u, c = ph.idle(); c["RequestType"] != "InstallProfile" {
		t.Fatal("ertelenen komut yeniden gelmedi", c)
	}
	ph.ack(u, nil)
	if len(seen) != 5 { // parola ve kısıtlama iki ayrı yüktür
		t.Fatal(seen)
	}
	for _, x := range cs {
		if s := cmdState(t, x["id"]); s["state"] != "done" {
			t.Fatal(s)
		}
	}

	// Uygulama, kilit, parola sıfırlama, kayıp modu, konum; hata yanıtı.
	admin.fails(t, 422, "POST", "/mdm/apps", obj{"name": "x", "platform": "ios", "store_id": "abc"})
	app := admin.ok(t, "POST", "/mdm/apps", obj{"name": "Slack " + suf, "platform": "ios", "store_id": fmt.Sprint(time.Now().UnixNano() % 1e9), "bundle_id": "com.tinyspeck.chatlyio"})
	run := func(body obj, want string, extra map[string]any) map[string]any {
		t.Helper()
		x := mcmd(t, id, body)
		u, c := ph.idle()
		if c["RequestType"] != want {
			t.Fatalf("%v: %v beklendi, %v", body, want, c)
		}
		ph.ack(u, extra)
		if s := cmdState(t, x["id"]); s["state"] != "done" {
			t.Fatal(s)
		}
		return c
	}
	run(obj{"type": "install_app", "ref_id": app["id"]}, "InstallApplication", map[string]any{"State": "Installing"})
	run(obj{"type": "remove_app", "ref_id": app["id"]}, "RemoveApplication", nil)
	run(obj{"type": "remove_profile", "ref_id": profs[0]["id"]}, "RemoveProfile", nil)
	run(obj{"type": "lock"}, "DeviceLock", nil)
	run(obj{"type": "restart"}, "RestartDevice", nil)
	run(obj{"type": "lost_on"}, "EnableLostMode", nil)
	run(obj{"type": "locate"}, "DeviceLocation", map[string]any{"Latitude": 41.01, "Longitude": 28.97})
	run(obj{"type": "lost_off"}, "DisableLostMode", nil)
	if c := run(obj{"type": "clear_passcode"}, "ClearPasscode", nil); string(c["UnlockToken"].([]byte)) != "kilit-anahtari" {
		t.Fatal("kilit açma anahtarı bozuk")
	}
	if l := admin.list(t, "/mdm/commands?limit=200"); fmt.Sprint(l.find("type", "locate")["result"]) == "" || l.find("type", "locate")["result"].(obj)["latitude"] != 41.01 {
		t.Fatal("konum kaydedilmedi")
	}
	bad := mcmd(t, id, obj{"type": "restart"})
	u, _ = ph.idle()
	ph.report(map[string]any{"Status": "Error", "CommandUUID": u, "ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": "Komut desteklenmiyor"}}})
	if s := cmdState(t, bad["id"]); s["state"] != "failed" || s["result"].(obj)["error"] != "Komut desteklenmiyor" {
		t.Fatal(s)
	}

	// Kimlik sertifikası dolmadan yenilenir.
	if _, err := st.Apps["mdm"].DB.Exec(context.Background(), "INSERT INTO mobile_commands(id,device_id,type,initiated_by) VALUES($1,$2,'renew','system')", platform.NewID(), id); err != nil {
		t.Fatal(err)
	}
	u, c = ph.idle()
	old := ph.cert.SerialNumber
	ph.installProfile(c["Payload"].([]byte))
	if ph.cert.SerialNumber.Cmp(old) == 0 {
		t.Fatal("sertifika yenilenmedi")
	}
	ph.ack(u, nil)

	// Başka telefon bu kaydı kullanamaz.
	real := ph.udid
	ph.udid = strings.ToUpper(platform.NewID())
	if code, _ := ph.put(ph.serve, map[string]any{"Status": "Idle", "UDID": ph.udid}, true); code != 401 {
		t.Fatal("kopyalanan kimlik kabul edildi", code)
	}
	ph.udid = real

	run(obj{"type": "wipe"}, "EraseDevice", nil)
	if x := mdev(t, id); x["status"] != "wiped" {
		t.Fatal(x)
	}
	if code, _ := ph.put(ph.serve, map[string]any{"Status": "Idle", "UDID": ph.udid}, true); code != 401 {
		t.Fatal("silinen cihaz hâlâ kabul ediliyor", code)
	}
}

func TestAppleRetireAndUnregistered(t *testing.T) {
	setupApple(t)
	ph, id := newPhone(t)
	ph.enroll()
	apns.mu.Lock()
	apns.gone[hex.EncodeToString(ph.token)] = true
	apns.mu.Unlock()
	mcmd(t, id, obj{"type": "lock"})
	eventually(t, "geçersiz bildirim anahtarı", func() bool { return strings.Contains(str(mdev(t, id)["push_error"]), "Unregistered") })
	x := mcmd(t, id, obj{"type": "retire"})
	for u, c := ph.idle(); c != nil; { // kuyruk sırayla boşalır; son komut yönetim profilini kaldırır
		if c["RequestType"] == "RemoveProfile" {
			if c["Identifier"] != "local.kurum.lms.mdm" {
				t.Fatal(c)
			}
			if code, _ := ph.put(ph.checkin, map[string]any{"MessageType": "CheckOut", "UDID": ph.udid, "Topic": ph.topic}, true); code != 200 {
				t.Fatal(code)
			}
			break
		}
		u, c = ph.ack(u, nil)
	}
	if s := cmdState(t, x["id"]); s["state"] != "done" || mdev(t, id)["status"] != "retired" {
		t.Fatal(s, mdev(t, id))
	}
	admin.ok(t, "DELETE", "/mdm/devices/"+id, nil)
}

// ---- Benzetilmiş Google (Android Management API) ----

type fakeGoogle struct {
	URL      string
	mu       sync.Mutex
	key      *rsa.PrivateKey
	policies map[string]obj
	ver      map[string]int
	devices  map[string]obj
	ops      map[string]obj
	tokens   map[string]obj
	cmds     []obj
	bad      []string
	schema   map[string]any
}

var goog = newGoogle()

func newGoogle() *fakeGoogle {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeGoogle{key: k, policies: map[string]obj{}, ver: map[string]int{}, devices: map[string]obj{}, ops: map[string]obj{}, tokens: map[string]obj{}}
	if refDir != "" {
		b, err := os.ReadFile(filepath.Join(refDir, "gapi", "androidmanagement", "v1", "androidmanagement-api.json"))
		if err != nil {
			panic(err)
		}
		var d map[string]any
		if err := json.Unmarshal(b, &d); err != nil {
			panic(err)
		}
		f.schema = d
	}
	f.URL = httptest.NewServer(f).URL
	return f
}

// check, gövdeyi Google'ın keşif belgesindeki şemaya göre denetler: bilinmeyen alan, yanlış tür, listede olmayan değer.
func (f *fakeGoogle) check(path string, sc map[string]any, v any) {
	if r, ok := sc["$ref"].(string); ok {
		sc = f.schema["schemas"].(map[string]any)[r].(map[string]any)
	}
	add := func(m string, a ...any) { f.bad = append(f.bad, path+": "+fmt.Sprintf(m, a...)) }
	switch sc["type"] {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			add("nesne olmalı")
			return
		}
		props, _ := sc["properties"].(map[string]any)
		if props == nil {
			return // serbest biçimli alan (ör. openNetworkConfiguration)
		}
		for k, x := range m {
			p, ok := props[k].(map[string]any)
			if !ok {
				add("%s diye bir alan yok", k)
				continue
			}
			f.check(path+"."+k, p, x)
		}
	case "array":
		l, ok := v.([]any)
		if !ok {
			add("liste olmalı")
			return
		}
		for i, x := range l {
			f.check(fmt.Sprintf("%s[%d]", path, i), sc["items"].(map[string]any), x)
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			add("metin olmalı")
			return
		}
		if en, ok := sc["enum"].([]any); ok {
			for _, e := range en {
				if e == s {
					return
				}
			}
			add("%q geçerli değerlerden değil", s)
		}
		if sc["format"] == "int64" && !regexp.MustCompile(`^-?\d+$`).MatchString(s) {
			add("%q sayı değil", s)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			add("true/false olmalı")
		}
	case "integer", "number":
		if _, ok := v.(float64); !ok {
			add("sayı olmalı")
		}
	}
}

// method, isteğin yöntem ve sorgu parametrelerinin belgede tanımlı olduğunu doğrular ve gövde şemasını verir.
func (f *fakeGoogle) method(r *http.Request) map[string]any {
	var found map[string]any
	var walk func(m map[string]any)
	walk = func(m map[string]any) {
		for _, x := range m {
			res := x.(map[string]any)
			if ms, ok := res["methods"].(map[string]any); ok {
				for _, y := range ms {
					d := y.(map[string]any)
					re := "^/" + regexp.MustCompile(`\\\{[^}]*\\\}`).ReplaceAllString(regexp.QuoteMeta(d["flatPath"].(string)), `[^/:]+`) + "$"
					if d["httpMethod"] == r.Method && regexp.MustCompile(re).MatchString(r.URL.Path) {
						found = d
					}
				}
			}
			if sub, ok := res["resources"].(map[string]any); ok {
				walk(sub)
			}
		}
	}
	walk(f.schema["resources"].(map[string]any))
	return found
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	fail := func(code int, m string) { w.WriteHeader(code); reply(obj{"error": obj{"code": code, "message": m}}) }
	if r.URL.Path == "/token" {
		_ = r.ParseForm()
		p := strings.Split(r.Form.Get("assertion"), ".")
		if len(p) != 3 || r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			w.WriteHeader(400)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		h := sha256.Sum256([]byte(p[0] + "." + p[1]))
		if rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, h[:], sig) != nil {
			w.WriteHeader(401)
			reply(obj{"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
			return
		}
		reply(obj{"access_token": "erisim", "expires_in": 3600, "token_type": "Bearer"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer erisim" {
		fail(401, "kimlik yok")
		return
	}
	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	if len(raw) > 0 {
		if json.Unmarshal(raw, &body) != nil {
			fail(400, "JSON bozuk")
			return
		}
	}
	if f.schema != nil {
		d := f.method(r)
		if d == nil {
			f.bad = append(f.bad, r.Method+" "+r.URL.Path+": Google'da böyle bir uç yok")
			fail(404, "yok")
			return
		}
		for k := range r.URL.Query() {
			if d["parameters"].(map[string]any)[k] == nil {
				f.bad = append(f.bad, r.URL.Path+": "+k+" parametresi yok")
			}
		}
		if q, ok := d["request"].(map[string]any); ok && body != nil {
			f.check(q["$ref"].(string), q, body)
		}
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case name == "signupUrls":
		f.tokens["signup"] = obj{"callback": r.URL.Query().Get("callbackUrl")}
		reply(obj{"name": "signupUrls/C1", "url": "https://play.google.com/work/adminsignup?token=C1"})
	case name == "enterprises":
		if r.URL.Query().Get("enterpriseToken") != "KURUM-ANAHTARI" || r.URL.Query().Get("signupUrlName") != "signupUrls/C1" {
			fail(400, "enterpriseToken geçersiz")
			return
		}
		reply(obj{"name": "enterprises/LC1"})
	case strings.HasSuffix(name, "/enrollmentTokens"):
		if f.policies[str(body["policyName"])] == nil {
			fail(400, "politika yok")
			return
		}
		v := platform.NewID()
		f.tokens[v] = body
		reply(obj{"name": name + "/T", "value": v, "qrCode": `{"android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME":"com.google.android.apps.work.clouddpc/.receivers.CloudDeviceAdminReceiver","android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE":{"com.google.android.apps.work.clouddpc.EXTRA_ENROLLMENT_TOKEN":"` + v + `"}}`})
	case r.Method == "PATCH":
		f.ver[name]++
		body["version"] = fmt.Sprint(f.ver[name])
		f.policies[name] = body
		reply(body)
	case strings.HasSuffix(name, ":issueCommand"):
		op := strings.TrimSuffix(name, ":issueCommand") + "/operations/" + platform.NewID()
		f.ops[op] = obj{"name": op, "done": false}
		body["op"] = op
		f.cmds = append(f.cmds, body)
		reply(f.ops[op])
	case strings.HasSuffix(name, "/devices"):
		l := []obj{}
		for _, d := range f.devices {
			l = append(l, d)
		}
		reply(obj{"devices": l})
	case strings.Contains(name, "/operations/"):
		reply(f.ops[name])
	case r.Method == "DELETE" && f.devices[name] != nil:
		delete(f.devices, name)
		reply(obj{})
	default:
		fail(404, "bulunamadı "+name)
	}
}

// phone, Google'da kayıt olan benzetilmiş Android telefondur.
func (f *fakeGoogle) phone(token, posture string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.tokens[token]
	n := "enterprises/LC1/devices/" + platform.NewID()
	f.devices[n] = obj{"name": n, "state": "ACTIVE", "policyCompliant": true, "enrollmentTokenData": t["additionalData"], "appliedPolicyName": t["policyName"], "appliedPolicyVersion": "1", "lastStatusReportTime": time.Now().UTC().Format(time.RFC3339Nano),
		"hardwareInfo": obj{"brand": "samsung", "model": "SM-S931B", "serialNumber": "R5C"}, "softwareInfo": obj{"androidVersion": "16", "securityPatchLevel": "2026-12-01"}, "securityPosture": obj{"devicePosture": posture}}
	return n
}

func (f *fakeGoogle) problems(t testing.TB) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.bad {
		t.Error("Google şeması:", b)
	}
	f.bad = nil
}

var googleOnce sync.Once

func setupGoogle(t testing.TB) {
	googleOnce.Do(func() {
		sa := func(k *rsa.PrivateKey) string {
			b, _ := x509.MarshalPKCS8PrivateKey(k)
			j, _ := json.Marshal(obj{"type": "service_account", "project_id": "kurum-lms", "client_email": "lms@kurum-lms.iam.gserviceaccount.com", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})), "token_uri": "https://oauth2.googleapis.com/token"})
			return string(j)
		}
		wrong, _ := rsa.GenerateKey(rand.Reader, 2048)
		admin.fails(t, 422, "PUT", "/mdm/android", obj{"service_account_json": "{}"})
		admin.fails(t, 409, "PUT", "/mdm/android", obj{"service_account_json": sa(wrong)}) // Google'ın reddettiği anahtar kaydedilmez
		admin.ok(t, "PUT", "/mdm/android", obj{"service_account_json": sa(goog.key)})
		if u := str(admin.ok(t, "POST", "/mdm/android/signup", obj{})["url"]); !strings.HasPrefix(u, "https://play.google.com/") {
			t.Fatal(u)
		}
		cb := str(goog.tokens["signup"]["callback"])
		get := func(u string) int {
			r, err := http.Get(u)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			return r.StatusCode
		}
		if c := get(strings.Split(cb, "?")[0] + "?state=yanlis&enterpriseToken=KURUM-ANAHTARI"); c != 401 {
			t.Fatal("sahte dönüş kabul edildi", c)
		}
		if c := get(cb + "&enterpriseToken=KURUM-ANAHTARI"); c != 200 {
			t.Fatal(c)
		}
		if c := get(cb + "&enterpriseToken=KURUM-ANAHTARI"); c != 401 {
			t.Fatal("dönüş bağlantısı ikinci kez kullanıldı", c)
		}
		if x := admin.ok(t, "GET", "/mdm/connectors", nil); strings.Contains(fmt.Sprint(x), "PRIVATE KEY") || !strings.Contains(fmt.Sprint(x), "enterprises/LC1") {
			t.Fatal(x)
		}
	})
}

func TestAndroidEnterprise(t *testing.T) {
	setupGoogle(t)
	defer goog.problems(t)
	d := admin.ok(t, "POST", "/mdm/devices", obj{"name": "Galaxy", "platform": "android", "site_id": site(t, "Android"), "user_email": "can@kurum.local"})
	id := str(d["id"])
	u, _ := url.Parse(str(d["enrollment_url"]))
	if d["connector"] != "android" || u.Host != "enterprise.google.com" || d["qr_png"] == nil {
		t.Fatal(d)
	}
	pol := "enterprises/LC1/policies/" + id
	dn := goog.phone(u.Query().Get("et"), "SECURE")
	eventually(t, "Android kaydı", func() bool { return mdev(t, id)["status"] == "enrolled" })
	if x := mdev(t, id); x["model"] != "samsung SM-S931B" || x["os_version"] != "16" || x["serial_number"] != "R5C" || x["compromised"] != false {
		t.Fatal(x)
	}

	// Profil ve uygulamalar tek politikada birleşir; cihaz uygulayınca komut tamamlanır.
	suf := platform.NewID()[24:]
	var last obj
	for typ, pl := range map[string]obj{"wifi": {"ssid": "Kurum", "password": "gizli-parola"}, "vpn": {"android_package": "com.wireguard.android", "always_on": true}, "email": {"host": "posta.kurum.local", "domain": "KURUM"}, "restrictions": {"passcode_min_length": 6, "max_failed_attempts": 10, "auto_lock_minutes": 5, "block_camera": true, "block_screenshots": true, "block_usb_data": true, "block_app_install": true}} {
		p := admin.ok(t, "POST", "/mdm/profiles", obj{"name": "A " + typ + " " + suf, "type": typ, "payload": pl})
		last = mcmd(t, id, obj{"type": "install_profile", "ref_id": p["id"]})
	}
	app := admin.ok(t, "POST", "/mdm/apps", obj{"name": "Slack", "platform": "android", "store_id": "com.Slack" + suf})
	last = mcmd(t, id, obj{"type": "install_app", "ref_id": app["id"]})
	eventually(t, "politika yazıldı", func() bool { return cmdState(t, last["id"])["state"] == "sent" })
	goog.mu.Lock()
	b, _ := json.Marshal(goog.policies[pol])
	ver := goog.policies[pol]["version"]
	goog.mu.Unlock()
	for _, want := range []string{`"com.Slack` + suf + `"`, `"com.google.android.gm"`, `can@kurum.local`, `KURUM\\can@kurum.local`, `"CAMERA_ACCESS_DISABLED"`, `"Passphrase":"gizli-parola"`, `"alwaysOnVpnPackage"`, `"maximumTimeToLock":"300000"`, `"DISALLOW_USB_DATA_TRANSFER"`, `"passwordMinimumLength":6`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("politikada %s yok: %s", want, b)
		}
	}
	time.Sleep(time.Second)
	if s := cmdState(t, last["id"]); s["state"] != "sent" {
		t.Fatal("cihaz uygulamadan tamamlandı sayıldı", s)
	}
	set := func(k string, v any) { goog.mu.Lock(); goog.devices[dn][k] = v; goog.mu.Unlock() }
	set("appliedPolicyVersion", ver)
	eventually(t, "politika uygulandı", func() bool { return cmdState(t, last["id"])["state"] == "done" })
	last = mcmd(t, id, obj{"type": "remove_app", "ref_id": app["id"]})
	eventually(t, "uygulama kaldırıldı", func() bool {
		goog.mu.Lock()
		defer goog.mu.Unlock()
		b, _ := json.Marshal(goog.policies[pol])
		return !strings.Contains(string(b), "com.Slack"+suf)
	})

	// Komutlar: sonuç Google işleminden okunur.
	admin.fails(t, 409, "POST", "/mdm/commands", obj{"device_id": id, "type": "locate"})
	for typ, want := range map[string]string{"lock": "LOCK", "restart": "REBOOT", "clear_passcode": "RESET_PASSWORD", "lost_on": "START_LOST_MODE", "lost_off": "STOP_LOST_MODE"} {
		x := mcmd(t, id, obj{"type": typ})
		var op string
		eventually(t, want, func() bool {
			goog.mu.Lock()
			defer goog.mu.Unlock()
			for _, c := range goog.cmds {
				if c["type"] == want {
					op = str(c["op"])
				}
			}
			return op != ""
		})
		goog.mu.Lock()
		goog.ops[op] = obj{"name": op, "done": true}
		if typ == "restart" {
			goog.ops[op]["error"] = obj{"code": 9, "message": "Cihaz desteklemiyor"}
		}
		goog.mu.Unlock()
		want := map[bool]string{true: "failed", false: "done"}[typ == "restart"]
		eventually(t, typ+" sonucu", func() bool { return cmdState(t, x["id"])["state"] == want })
	}

	set("securityPosture", obj{"devicePosture": "POTENTIALLY_COMPROMISED"})
	eventually(t, "kırılmış sistem uyarısı", func() bool { x := mdev(t, id); return x["compromised"] == true && x["compliant"] == false })
	mcmd(t, id, obj{"type": "wipe"})
	eventually(t, "silindi", func() bool { return mdev(t, id)["status"] == "wiped" })
	goog.mu.Lock()
	if goog.devices[dn] != nil {
		t.Error("cihaz Google'dan silinmedi")
	}
	goog.mu.Unlock()

	// Kullanıcı iş profilini kendisi kaldırırsa cihaz yönetim dışı görünür.
	d = admin.ok(t, "POST", "/mdm/devices", obj{"name": "Kişisel", "platform": "android", "ownership": "personal", "site_id": site(t, "Android")})
	u, _ = url.Parse(str(d["enrollment_url"]))
	if x := goog.tokens[u.Query().Get("et")]; x["allowPersonalUsage"] != "PERSONAL_USAGE_ALLOWED" {
		t.Fatal(x)
	}
	dn = goog.phone(u.Query().Get("et"), "SECURE")
	eventually(t, "kişisel cihaz", func() bool { return mdev(t, str(d["id"]))["status"] == "enrolled" })
	goog.mu.Lock()
	delete(goog.devices, dn)
	goog.mu.Unlock()
	eventually(t, "yönetimden çıktı", func() bool { return mdev(t, str(d["id"]))["status"] == "retired" })
}

// Denetleyicinin kendisi de sınanır: hatalı alan, tür ve değerleri gerçekten yakalamalı.
func TestReferenceChecksCatchMistakes(t *testing.T) {
	if refDir == "" {
		t.Skip("LMS_REF_DIR tanımlı değil")
	}
	wifi := appleDefs(t, "profiles")["com.apple.wifi.managed"]
	if e := checkKeys("w", wifi.Keys, map[string]any{"SSID_STR": "x", "AutoJoin": true, "EncryptionType": "WPA2"}, commonKeys); len(e) != 0 {
		t.Fatal(e)
	}
	for _, m := range []map[string]any{{"SSID": "x"}, {"SSID_STR": "x", "AutoJoin": "evet"}, {"SSID_STR": "x", "EncryptionType": "WPA9"}} {
		if len(checkKeys("w", wifi.Keys, m, commonKeys)) == 0 {
			t.Errorf("Apple denetimi hatayı kaçırdı: %v", m)
		}
	}
	f := &fakeGoogle{schema: goog.schema}
	pol := map[string]any{"$ref": "Policy"}
	if f.check("p", pol, map[string]any{"cameraAccess": "CAMERA_ACCESS_DISABLED", "maximumTimeToLock": "1000"}); len(f.bad) != 0 {
		t.Fatal(f.bad)
	}
	for _, m := range []map[string]any{{"cameraAccess": "KAPALI"}, {"kamera": true}, {"maximumTimeToLock": "bin"}, {"screenCaptureDisabled": "true"}} {
		if f.bad = nil; true {
			f.check("p", pol, m)
		}
		if len(f.bad) == 0 {
			t.Errorf("Google denetimi hatayı kaçırdı: %v", m)
		}
	}
}
