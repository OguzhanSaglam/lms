package mdm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

// Apple MDM protokolü (https://developer.apple.com/documentation/devicemanagement):
//   - Cihaz, kayıt profilini indirir; kimlik sertifikasını SCEP ile alır (özel anahtar cihazda üretilir).
//   - Check-in ve komut istekleri bu sertifikayla imzalanır (Mdm-Signature).
//   - Bekleyen komut varken cihaz APNs ile uyandırılır.

type appleState struct {
	mu   sync.Mutex
	hc   *http.Client
	from time.Time // hc'nin üretildiği sertifikanın kayıt zamanı
}

type appleSecret struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

type connector struct {
	Secret  []byte
	Public  json.RawMessage
	Updated time.Time
}

func (s *svc) connector(ctx context.Context, q p.Querier, name string) (*connector, error) {
	var c connector
	err := q.QueryRow(ctx, "SELECT secret,public,updated_at FROM mobile_connectors WHERE name=$1", name).Scan(&c.Secret, &c.Public, &c.Updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.Secret, err = s.seal.Open(c.Secret, "connector:"+name)
	return &c, err
}

func (s *svc) saveConnector(ctx context.Context, q p.Querier, name string, secret any, public any) error {
	b, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	pub, err := json.Marshal(public)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, "INSERT INTO mobile_connectors(name,secret,public) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET secret=excluded.secret, public=excluded.public, updated_at=now()", name, s.seal.Seal(b, "connector:"+name), string(pub))
	return err
}

func pemKey(k *rsa.PrivateKey) string {
	b, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
}

func (s *svc) appleRoutes() {
	a := s.App
	a.Read("GET /api/v1/mdm/connectors", "mdm.read", func(c *p.Ctx) (any, error) {
		return c.Many("SELECT name,public,updated_at FROM mobile_connectors WHERE name IN ('apple','android','apple_csr') ORDER BY name")
	})
	// Apple Push sertifikası isteği. Apple, isteğin bir MDM üreticisi sertifikasıyla imzalanmasını ister; bkz. docs/13.
	a.Write("POST /api/v1/mdm/apple/csr", "mdm.manage", "mdm.apple.csr", func(c *p.Ctx) (any, error) {
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "LMS MDM Push", Organization: []string{org}}, SignatureAlgorithm: x509.SHA256WithRSA}, k)
		if err != nil {
			return nil, err
		}
		if err := s.saveConnector(c, c.DB(), "apple_csr", appleSecret{Key: pemKey(k)}, dict{}); err != nil {
			return nil, err
		}
		return dict{"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}, nil
	})
	a.Write("PUT /api/v1/mdm/apple", "mdm.manage", "mdm.apple.configure", func(c *p.Ctx) (any, error) {
		var in struct {
			Cert string `json:"certificate_pem"`
			Key  string `json:"key_pem"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Key == "" {
			x, err := s.connector(c, c.DB(), "apple_csr")
			if err != nil {
				return nil, err
			}
			var sec appleSecret
			if x == nil || json.Unmarshal(x.Secret, &sec) != nil {
				return nil, p.Invalid("key_pem", "önce sertifika isteği oluşturun ya da anahtarı da yükleyin")
			}
			in.Key = sec.Key
		}
		pair, err := tls.X509KeyPair([]byte(in.Cert), []byte(in.Key))
		if err != nil {
			return nil, p.Invalid("certificate_pem", "sertifika okunamadı ya da istekteki anahtarla eşleşmiyor")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
		topic := pushTopic(leaf)
		if !strings.HasPrefix(topic, "com.apple.mgmt.") {
			return nil, p.Invalid("certificate_pem", "bu bir Apple MDM Push sertifikası değil")
		}
		if time.Now().After(leaf.NotAfter) {
			return nil, p.Invalid("certificate_pem", "sertifikanın süresi dolmuş")
		}
		old, err := s.connector(c, c.DB(), "apple")
		if err != nil {
			return nil, err
		}
		if old != nil {
			var pub struct{ Topic string }
			var n int
			_ = json.Unmarshal(old.Public, &pub)
			if err := c.DB().QueryRow(c, "SELECT count(*) FROM mobile_devices WHERE connector='apple' AND status='enrolled'").Scan(&n); err != nil {
				return nil, err
			}
			if pub.Topic != topic && n > 0 { // konu değişirse kayıtlı cihazlara bir daha ulaşılamaz
				return nil, p.Conflict("Bu sertifikanın konusu öncekinden farklı; kayıtlı cihazlarla bağlantı kopar. Apple sitesinde yeni sertifika almak yerine eskisini yenileyin")
			}
		}
		pub := dict{"topic": topic, "expires_at": leaf.NotAfter.UTC(), "subject": leaf.Subject.CommonName}
		c.Target("mobile_connector", p.NewID(), pub)
		if err := s.saveConnector(c, c.DB(), "apple", appleSecret{in.Cert, in.Key}, pub); err != nil {
			return nil, err
		}
		return pub, nil
	})

	// ---- Cihazın kullandığı uçlar ----
	a.Public("GET /api/v1/mdm/apple/enroll/{token}", func(c *p.Ctx) (any, error) {
		if !a.Limit(c, "mdm-enroll:"+p.ClientIP(c.R), 60) {
			return nil, p.TooMany()
		}
		tok := strings.TrimSuffix(c.R.PathValue("token"), ".mobileconfig")
		var id string
		if err := c.DB().QueryRow(c, "SELECT id FROM mobile_devices WHERE enroll_hash=$1 AND enroll_expires_at>now() AND connector='apple'", p.HashToken(tok)).Scan(&id); err != nil {
			return nil, p.NotFound("Kayıt bağlantısı")
		}
		b, err := s.enrollProfile(c, c.DB(), id, tok)
		if err != nil {
			return nil, err
		}
		w := c.Raw()
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="lms.mobileconfig"`)
		_, _ = w.Write(b)
		return nil, nil
	})
	a.Public("GET /api/v1/mdm/apple/scep", s.scep)
	a.Public("POST /api/v1/mdm/apple/scep", s.scep)
	a.Public("PUT /api/v1/mdm/apple/checkin", s.appleCheckin)
	a.Public("PUT /api/v1/mdm/apple/server", s.appleServer)
}

func pushTopic(c *x509.Certificate) string {
	for _, n := range c.Subject.Names {
		if n.Type.String() == "0.9.2342.19200300.100.1.1" { // UID
			v, _ := n.Value.(string)
			return v
		}
	}
	return ""
}

// mobileCA, cihaz kimliklerini imzalayan ayrı kök sertifikadır. SCEP, RSA anahtar gerektirdiği için ana CA kullanılmaz.
func (s *svc) mobileCA(ctx context.Context, q p.Querier) (*x509.Certificate, *rsa.PrivateKey, error) {
	x, err := s.connector(ctx, q, "apple_ca")
	if err != nil {
		return nil, nil, err
	}
	if x == nil {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, nil, err
		}
		t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "LMS Mobile CA", Organization: []string{org}}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(15, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
		der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if err != nil {
			return nil, nil, err
		}
		b, _ := json.Marshal(appleSecret{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Key: pemKey(k)})
		if _, err := q.Exec(ctx, "INSERT INTO mobile_connectors(name,secret) VALUES('apple_ca',$1) ON CONFLICT DO NOTHING", s.seal.Seal(b, "connector:apple_ca")); err != nil {
			return nil, nil, err
		}
		if x, err = s.connector(ctx, q, "apple_ca"); err != nil || x == nil {
			return nil, nil, errors.Join(err, errors.New("mobil CA okunamadı"))
		}
	}
	var sec appleSecret
	if err := json.Unmarshal(x.Secret, &sec); err != nil {
		return nil, nil, err
	}
	pair, err := tls.X509KeyPair([]byte(sec.Cert), []byte(sec.Key))
	if err != nil {
		return nil, nil, err
	}
	crt, err := x509.ParseCertificate(pair.Certificate[0])
	return crt, pair.PrivateKey.(*rsa.PrivateKey), err
}

const enrollID = "local.kurum.lms.mdm"

func (s *svc) base() string {
	return strings.TrimSuffix(s.Cfg.Str("PUBLIC_URL", "https://lms.kurum.local"), "/") + "/api/v1/mdm/apple"
}

// enrollProfile, SCEP ve MDM yüklerini taşıyan kayıt profilini üretir. Konsolun TLS anahtarı bu servise verilmişse imzalanır.
func (s *svc) enrollProfile(ctx context.Context, q p.Querier, id, token string) ([]byte, error) {
	x, err := s.connector(ctx, q, "apple")
	if err != nil {
		return nil, err
	}
	if x == nil {
		return nil, p.Conflict("Apple bağlantısı kurulmamış")
	}
	var pub struct{ Topic string }
	if err := json.Unmarshal(x.Public, &pub); err != nil {
		return nil, err
	}
	ca, _, err := s.mobileCA(ctx, q)
	if err != nil {
		return nil, err
	}
	fp := sha1.Sum(ca.Raw) // SCEP profili parmak izini SHA-1 ister
	scepUUID := strings.ToUpper(p.NewID())
	d := payload("Configuration", enrollID, strings.ToUpper(id), s.Cfg.Tr("LMS cihaz yönetimi"), dict{
		"PayloadDescription": s.Cfg.Tr("Bu profil cihazınızı kurumunuzun yönetimine kaydeder."),
		"PayloadScope":       "System",
		"PayloadContent": []any{
			payload("com.apple.security.scep", enrollID+".scep", scepUUID, "LMS SCEP", dict{"PayloadContent": dict{
				"URL": s.base() + "/scep", "Name": "LMS", "Subject": []any{[]any{[]any{"O", org}}, []any{[]any{"CN", id}}}, "Challenge": token,
				"Keysize": 2048, "Key Type": "RSA", "Key Usage": 5, "CAFingerprint": fp[:], "Retries": 3, "RetryDelay": 10}}),
			payload("com.apple.mdm", enrollID+".mdm", strings.ToUpper(p.NewID()), "LMS MDM", dict{
				"ServerURL": s.base() + "/server", "CheckInURL": s.base() + "/checkin", "Topic": pub.Topic, "IdentityCertificateUUID": scepUUID,
				"SignMessage": true, "CheckOutWhenRemoved": true, "AccessRights": 8191, "ServerCapabilities": []any{"com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken"}}),
		}})
	b, err := plist.MarshalIndent(d, " ")
	if err != nil {
		return nil, err
	}
	if s.Cfg["TLS_CERT"] == "" || s.Cfg["TLS_KEY"] == "" {
		return b, nil
	}
	pair, err := tls.X509KeyPair([]byte(s.Cfg["TLS_CERT"]), []byte(s.Cfg["TLS_KEY"]))
	if err != nil {
		return b, nil
	}
	var chain []*x509.Certificate
	for _, der := range pair.Certificate {
		if c, err := x509.ParseCertificate(der); err == nil {
			chain = append(chain, c)
		}
	}
	sd, err := pkcs7.NewSignedData(b)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSignerChain(chain[0], pair.PrivateKey, chain[1:], pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return sd.Finish()
}

// scep, cihazın kimlik sertifikasını verir. Meydan okuma parolası tek cihazlık kayıt anahtarıdır.
func (s *svc) scep(c *p.Ctx) (any, error) {
	if !s.Limit(c, "mdm-scep:"+p.ClientIP(c.R), 120) {
		return nil, p.TooMany()
	}
	w := c.Raw()
	ca, key, err := s.mobileCA(c, c.DB())
	if err != nil {
		return nil, err
	}
	var msg []byte
	switch op := c.R.URL.Query().Get("operation"); op {
	case "GetCACaps":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "SHA-256\nAES\nPOSTPKIOperation\nSCEPStandard\nRenewal\n")
		return nil, nil
	case "GetCACert":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(ca.Raw)
		return nil, nil
	case "PKIOperation":
		if c.R.Method == "POST" {
			msg, err = io.ReadAll(io.LimitReader(c.R.Body, 1<<20))
		} else {
			msg, err = base64.StdEncoding.DecodeString(c.R.URL.Query().Get("message"))
		}
		if err != nil {
			return nil, p.BadRequest("SCEP iletisi okunamadı")
		}
	default:
		return nil, p.BadRequest("SCEP işlemi desteklenmiyor")
	}
	// İstek, cihazın kendi ürettiği geçici sertifikayla imzalıdır; yetkiyi meydan okuma parolası verir.
	m, err := scep.ParsePKIMessage(msg)
	if err != nil {
		return nil, p.BadRequest("SCEP iletisi okunamadı")
	}
	if err := m.DecryptPKIEnvelope(ca, key); err != nil || m.CSRReqMessage == nil || m.CSRReqMessage.CSR == nil {
		return nil, p.BadRequest("SCEP zarfı açılamadı")
	}
	reply := func(r *scep.PKIMessage, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		w.Header().Set("Content-Type", "application/x-pki-message")
		_, _ = w.Write(r.Raw)
		return nil, nil
	}
	csr := m.CSRReqMessage.CSR
	var id string
	err = c.DB().QueryRow(c, "SELECT id FROM mobile_devices WHERE enroll_hash=$1 AND enroll_expires_at>now() AND connector='apple' FOR UPDATE", p.HashToken(m.CSRReqMessage.ChallengePassword)).Scan(&id)
	rk, isRSA := csr.PublicKey.(*rsa.PublicKey)
	if err != nil || csr.CheckSignature() != nil || !isRSA || rk.N.BitLen() < 2048 {
		s.Log.WarnContext(c, "SCEP isteği reddedildi", "ip", p.ClientIP(c.R))
		return reply(m.Fail(ca, key, scep.BadRequest))
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id, Organization: []string{org}}, NotBefore: time.Now().Add(-10 * time.Minute), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, ca, csr.PublicKey, key) // kimlik istekten değil, kayıt anahtarından gelir
	if err != nil {
		return nil, err
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, err := c.Exec("UPDATE mobile_devices SET cert_expires_at=$2 WHERE id=$1", id, crt.NotAfter); err != nil {
		return nil, err
	}
	return reply(m.Success(ca, key, crt))
}

// appleDevice, isteğin gövdesini okur ve imzasından cihazı doğrular.
func (s *svc) appleDevice(c *p.Ctx) (id string, body []byte, err error) {
	if !s.Limit(c, "mdm:"+p.ClientIP(c.R), 600) {
		return "", nil, p.TooMany()
	}
	if body, err = io.ReadAll(io.LimitReader(c.R.Body, 8<<20)); err != nil {
		return "", nil, p.BadRequest("İstek okunamadı")
	}
	bad := p.Unauthorized("Cihaz imzası geçersiz")
	sig, err := base64.StdEncoding.DecodeString(c.R.Header.Get("Mdm-Signature"))
	if err != nil || len(sig) == 0 {
		return "", nil, bad
	}
	p7, err := pkcs7.Parse(sig)
	if err != nil {
		return "", nil, bad
	}
	p7.Content = body
	crt := p7.GetOnlySigner()
	if crt == nil || p7.Verify() != nil {
		return "", nil, bad
	}
	ca, _, err := s.mobileCA(c, c.DB())
	if err != nil {
		return "", nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := crt.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", nil, bad
	}
	return crt.Subject.CommonName, body, nil
}

type appleMsg struct {
	Type       string `plist:"MessageType"`
	UDID       string `plist:"UDID"`
	Enrollment string `plist:"EnrollmentID"` // kişisel cihaz (User Enrollment) UDID vermez
	UserID     string `plist:"UserID"`
	Topic      string `plist:"Topic"`
	Token      []byte `plist:"Token"`
	Magic      string `plist:"PushMagic"`
	Unlock     []byte `plist:"UnlockToken"`
	OS         string `plist:"OSVersion"`
	Model      string `plist:"ProductName"`
	Serial     string `plist:"SerialNumber"`

	Status  string `plist:"Status"`
	Command string `plist:"CommandUUID"`
	Errors  []struct {
		Local string `plist:"LocalizedDescription"`
		US    string `plist:"USEnglishDescription"`
		Code  int    `plist:"ErrorCode"`
	} `plist:"ErrorChain"`
	Query    dict    `plist:"QueryResponses"`
	Security dict    `plist:"SecurityInfo"`
	Lat      float64 `plist:"Latitude"`
	Lon      float64 `plist:"Longitude"`
}

func (m *appleMsg) id() string {
	if m.UDID != "" {
		return m.UDID
	}
	return m.Enrollment
}

func (s *svc) appleCheckin(c *p.Ctx) (any, error) {
	id, body, err := s.appleDevice(c)
	if err != nil {
		return nil, err
	}
	var m appleMsg
	if err := plist.Unmarshal(body, &m); err != nil {
		return nil, p.BadRequest("Check-in iletisi okunamadı")
	}
	w := c.Raw()
	ok := func() (any, error) { w.WriteHeader(200); return nil, nil }
	var udid *string
	var st string
	if err := c.DB().QueryRow(c, "SELECT udid,status FROM mobile_devices WHERE id=$1 AND connector='apple' FOR UPDATE", id).Scan(&udid, &st); err != nil {
		return nil, p.Unauthorized("Cihaz kayıtlı değil")
	}
	if st == "wiped" || st == "retired" {
		return nil, p.Unauthorized("Cihaz kayıtlı değil")
	}
	if udid != nil && *udid != m.id() {
		return nil, p.Unauthorized("Bu kayıt başka bir cihaza ait")
	}
	if m.UserID != "" { // macOS kullanıcı kanalı yönetilmez
		if m.Type == "UserAuthenticate" {
			w.WriteHeader(http.StatusGone)
			return nil, nil
		}
		return ok()
	}
	switch m.Type {
	case "Authenticate":
		if m.id() == "" {
			return nil, p.BadRequest("UDID yok")
		}
		// Aynı telefon yeniden kaydediliyorsa eski kayıt kapanır.
		if _, err := c.Exec("UPDATE mobile_devices SET status='retired', udid=NULL WHERE udid=$1 AND id<>$2", m.id(), id); err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE mobile_devices SET udid=$2, os_version=coalesce(nullif($3,''),os_version), model=coalesce(nullif($4,''),model), serial_number=coalesce(nullif($5,''),serial_number), push_token=NULL, push_magic=NULL, unlock_token=NULL, last_seen_at=now() WHERE id=$1", id, m.id(), m.OS, m.Model, m.Serial); err != nil {
			return nil, err
		}
		return ok()
	case "TokenUpdate":
		if len(m.Token) == 0 || m.Magic == "" {
			return nil, p.BadRequest("Bildirim anahtarı yok")
		}
		var ul []byte
		if len(m.Unlock) > 0 {
			ul = s.seal.Seal(m.Unlock, "unlock:"+id)
		}
		if _, err := c.Exec("UPDATE mobile_devices SET status='enrolled', enroll_hash=NULL, push_token=$2, push_magic=$3, unlock_token=coalesce($4,unlock_token), push_error='', last_seen_at=now() WHERE id=$1", id, hex.EncodeToString(m.Token), m.Magic, ul); err != nil {
			return nil, err
		}
		if st != "enrolled" {
			for _, t := range []string{"refresh", "security_info"} {
				if _, err := c.Exec("INSERT INTO mobile_commands(id,device_id,type,initiated_by) VALUES($1,$2,$3,'system')", p.NewID(), id, t); err != nil {
					return nil, err
				}
			}
			if err := c.Emit(p.TopicMDMUpdated, id, dict{"device_id": id, "compromised": false, "at": time.Now().UTC()}); err != nil {
				return nil, err
			}
		}
		return ok()
	case "CheckOut":
		if _, err := c.Exec("UPDATE mobile_devices SET status=CASE WHEN status='wiped' THEN status ELSE 'retired' END, push_token=NULL WHERE id=$1", id); err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE mobile_commands SET state=CASE WHEN type='retire' THEN 'done' ELSE 'cancelled' END, updated_at=now() WHERE device_id=$1 AND state IN ('queued','sent')", id); err != nil {
			return nil, err
		}
		if err := c.Emit(p.TopicMDMUpdated, id, dict{"device_id": id, "compromised": false, "at": time.Now().UTC()}); err != nil {
			return nil, err
		}
		return ok()
	case "GetBootstrapToken":
		b, err := plist.Marshal(dict{})
		if err != nil {
			return nil, err
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write(b)
		return nil, nil
	}
	return ok() // SetBootstrapToken gibi, bu sürümde kullanılmayan iletiler
}

// appleServer, komut kuyruğudur: cihaz önceki komutun sonucunu bildirir, sıradakini alır. Boş yanıt "komut yok" demektir.
func (s *svc) appleServer(c *p.Ctx) (any, error) {
	id, body, err := s.appleDevice(c)
	if err != nil {
		return nil, err
	}
	var m appleMsg
	if err := plist.Unmarshal(body, &m); err != nil {
		return nil, p.BadRequest("Yanıt okunamadı")
	}
	var udid *string
	var st, name, email string
	if err := c.DB().QueryRow(c, "SELECT udid,status,name,user_email FROM mobile_devices WHERE id=$1 AND connector='apple' FOR UPDATE", id).Scan(&udid, &st, &name, &email); err != nil || st != "enrolled" || (udid != nil && *udid != m.id()) {
		return nil, p.Unauthorized("Cihaz kayıtlı değil")
	}
	w := c.Raw()
	if m.UserID != "" {
		w.WriteHeader(200)
		return nil, nil
	}
	if _, err := c.Exec("UPDATE mobile_devices SET last_seen_at=now() WHERE id=$1", id); err != nil {
		return nil, err
	}
	if m.Command != "" && p.IsUUID(strings.ToLower(m.Command)) {
		gone, err := s.appleResult(c, id, &m)
		if err != nil {
			return nil, err
		}
		if gone {
			w.WriteHeader(200)
			return nil, nil
		}
	}
	// "Şimdi değil" denen komut aynı bağlantıda yeniden gönderilmez; sonraki bağlantıda (Idle) denenir.
	cond := "AND NOT not_now"
	if m.Status == "Idle" {
		cond = ""
	}
	for {
		var x struct {
			ID   string  `json:"id"`
			Type string  `json:"type"`
			Ref  *string `json:"ref_id"`
		}
		err := c.Into(&x, "UPDATE mobile_commands SET state='sent', not_now=false, updated_at=now() WHERE id=(SELECT id FROM mobile_commands WHERE device_id=$1 AND state IN ('queued','sent') "+cond+" ORDER BY id LIMIT 1) RETURNING id,type,ref_id", id)
		if errors.Is(err, pgx.ErrNoRows) {
			w.WriteHeader(200)
			return nil, c.Emit(p.TopicMDMUpdated, id, dict{"device_id": id, "compromised": false, "at": time.Now().UTC()})
		}
		if err != nil {
			return nil, err
		}
		cmd, err := s.appleCommand(c, id, email, x.Type, x.Ref)
		if err != nil { // bu komut hiç gönderilemez; kuyruğu tıkamasın
			if _, e := c.Exec("UPDATE mobile_commands SET state='failed', result=$2::jsonb, updated_at=now() WHERE id=$1", x.ID, errJSON(err)); e != nil {
				return nil, e
			}
			continue
		}
		b, err := plist.MarshalIndent(dict{"CommandUUID": strings.ToUpper(x.ID), "Command": cmd}, " ")
		if err != nil {
			return nil, err
		}
		w.Header().Set("Content-Type", "application/xml; charset=UTF-8")
		_, _ = w.Write(b)
		return nil, nil
	}
}

func errJSON(err error) string {
	msg := err.Error()
	var pr *p.Problem
	if errors.As(err, &pr) {
		msg = pr.Detail
	}
	b, _ := json.Marshal(dict{"error": msg})
	return string(b)
}

func (s *svc) appleResult(c *p.Ctx, id string, m *appleMsg) (gone bool, err error) {
	state, res := "done", dict{}
	switch m.Status {
	case "Acknowledged":
	case "NotNow":
		_, err := c.Exec("UPDATE mobile_commands SET state='queued', not_now=true, updated_at=now() WHERE id=$1 AND device_id=$2 AND state='sent'", strings.ToLower(m.Command), id)
		return false, err
	case "Error", "CommandFormatError":
		state = "failed"
		res["error"] = m.Status
		if len(m.Errors) > 0 {
			if res["error"] = m.Errors[0].Local; m.Errors[0].Local == "" {
				res["error"] = m.Errors[0].US
			}
			res["code"] = m.Errors[0].Code
		}
	default:
		return false, nil
	}
	if m.Lat != 0 || m.Lon != 0 {
		res["latitude"], res["longitude"] = m.Lat, m.Lon
	}
	b, _ := json.Marshal(res)
	var typ string
	var ref *string
	if err := c.DB().QueryRow(c, "UPDATE mobile_commands SET state=$3, result=$4::jsonb, updated_at=now() WHERE id=$1 AND device_id=$2 AND state='sent' RETURNING type,ref_id", strings.ToLower(m.Command), id, state, string(b)).Scan(&typ, &ref); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if state != "done" {
		return false, nil
	}
	return typ == "wipe" || typ == "retire", applied(c, c.DB(), id, typ, ref, m.Query, m.Security)
}

// applied, tamamlanan komutun kayıtlardaki etkisidir (her iki platformda ortak).
func applied(ctx context.Context, q p.Querier, id, typ string, ref *string, query, sec dict) error {
	var err error
	str := func(k string) string { v, _ := query[k].(string); return v }
	switch typ {
	case "wipe":
		_, err = q.Exec(ctx, "UPDATE mobile_devices SET status='wiped', token_hash=NULL, push_token=NULL WHERE id=$1", id)
	case "retire":
		_, err = q.Exec(ctx, "UPDATE mobile_devices SET status='retired', token_hash=NULL, push_token=NULL WHERE id=$1", id)
	case "install_profile", "install_app":
		_, err = q.Exec(ctx, "INSERT INTO mobile_assignments(device_id,kind,ref_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", id, strings.TrimPrefix(typ, "install_"), ref)
	case "remove_profile", "remove_app":
		_, err = q.Exec(ctx, "DELETE FROM mobile_assignments WHERE device_id=$1 AND kind=$2 AND ref_id=$3", id, strings.TrimPrefix(typ, "remove_"), ref)
	case "refresh":
		if len(query) > 0 {
			b, _ := json.Marshal(query)
			_, err = q.Exec(ctx, "UPDATE mobile_devices SET os_version=coalesce(nullif($2,''),os_version), model=coalesce(nullif($3,''),model), serial_number=coalesce(nullif($4,''),serial_number), details=details||$5::jsonb WHERE id=$1", id, str("OSVersion"), firstOf(str("ModelName"), str("ProductName"), str("Model")), str("SerialNumber"), string(b))
		}
	case "security_info":
		if len(sec) > 0 {
			ok := true
			for _, k := range []string{"PasscodeCompliant", "PasscodeCompliantWithProfiles"} {
				if v, has := sec[k].(bool); has && !v {
					ok = false
				}
			}
			b, _ := json.Marshal(sec)
			_, err = q.Exec(ctx, "UPDATE mobile_devices SET compliant=$2, details=details||$3::jsonb WHERE id=$1", id, ok, string(b))
		}
	}
	return err
}

func firstOf(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// appleCommand, LMS komutunu Apple'ın RequestType'ına çevirir.
func (s *svc) appleCommand(c *p.Ctx, id, email, typ string, ref *string) (dict, error) {
	switch typ {
	case "lock":
		return dict{"RequestType": "DeviceLock", "Message": s.Cfg.Tr("Bu cihaz kurumunuz tarafından kilitlendi.")}, nil
	case "wipe":
		return dict{"RequestType": "EraseDevice", "PreserveDataPlan": true}, nil
	case "retire": // yalnızca kurumun yükledikleri silinir; kişisel veriler kalır
		return dict{"RequestType": "RemoveProfile", "Identifier": enrollID}, nil
	case "restart":
		return dict{"RequestType": "RestartDevice"}, nil
	case "lost_on":
		return dict{"RequestType": "EnableLostMode", "Message": s.Cfg.Tr("Bu cihaz kayıp. Lütfen kurumun BT birimine ulaştırın.")}, nil
	case "lost_off":
		return dict{"RequestType": "DisableLostMode"}, nil
	case "locate":
		return dict{"RequestType": "DeviceLocation"}, nil
	case "security_info":
		return dict{"RequestType": "SecurityInfo"}, nil
	case "refresh":
		return dict{"RequestType": "DeviceInformation", "Queries": []any{"UDID", "DeviceName", "OSVersion", "BuildVersion", "ModelName", "Model", "ProductName", "SerialNumber", "IsSupervised", "DeviceCapacity", "AvailableDeviceCapacity", "BatteryLevel", "IsActivationLockEnabled"}}, nil
	case "clear_passcode":
		var enc []byte
		if err := c.DB().QueryRow(c, "SELECT unlock_token FROM mobile_devices WHERE id=$1", id).Scan(&enc); err != nil {
			return nil, err
		}
		if len(enc) == 0 {
			return nil, p.Conflict("Cihaz kilit açma anahtarı vermemiş")
		}
		b, err := s.seal.Open(enc, "unlock:"+id)
		return dict{"RequestType": "ClearPasscode", "UnlockToken": b}, err
	case "renew": // kimlik sertifikası dolmadan aynı profil yeni SCEP anahtarıyla yeniden yüklenir
		tok := p.RandomToken(24)
		if _, err := c.Exec("UPDATE mobile_devices SET enroll_hash=$2, enroll_expires_at=now()+interval '1 day' WHERE id=$1", id, p.HashToken(tok)); err != nil {
			return nil, err
		}
		b, err := s.enrollProfile(c, c.DB(), id, tok)
		return dict{"RequestType": "InstallProfile", "Payload": b}, err
	case "install_profile", "remove_profile":
		if ref == nil {
			return nil, p.Invalid("ref_id", "profil seçin")
		}
		if typ == "remove_profile" {
			return dict{"RequestType": "RemoveProfile", "Identifier": profileID(*ref)}, nil
		}
		x, err := s.profile(c, *ref)
		if err != nil {
			return nil, err
		}
		d, err := appleProfile(x.ID, x.Name, x.Type, x.Payload, email)
		if err != nil {
			return nil, err
		}
		b, err := plist.MarshalIndent(d, " ")
		return dict{"RequestType": "InstallProfile", "Payload": b}, err
	case "install_app", "remove_app":
		if ref == nil {
			return nil, p.Invalid("ref_id", "uygulama seçin")
		}
		var store, plat, bundle string
		if err := c.DB().QueryRow(c, "SELECT store_id,platform,bundle_id FROM mobile_apps WHERE id=$1", *ref).Scan(&store, &plat, &bundle); err != nil {
			return nil, err
		}
		if plat != "ios" {
			return nil, p.Conflict("Uygulama bu platform için değil")
		}
		if typ == "remove_app" {
			if bundle == "" {
				return nil, p.Conflict("Uygulamanın paket kimliği (bundle ID) girilmemiş")
			}
			return dict{"RequestType": "RemoveApplication", "Identifier": bundle}, nil
		}
		n, ok := new(big.Int).SetString(strings.TrimPrefix(store, "id"), 10)
		if !ok {
			return nil, p.Conflict("App Store numarası geçersiz")
		}
		return dict{"RequestType": "InstallApplication", "iTunesStoreID": n.Int64(), "ManagementFlags": 1, "Options": dict{"PurchaseMethod": 0}}, nil // 1: yönetim kalkınca uygulama da silinir
	}
	return nil, p.Conflict("Bu komut iPhone ve iPad'de yok")
}

func (s *svc) profile(c *p.Ctx, id string) (*assigned, error) {
	x := assigned{Kind: "profile", ID: id}
	var enc []byte
	if err := c.DB().QueryRow(c, "SELECT name,type,payload_encrypted FROM mobile_profiles WHERE id=$1", id).Scan(&x.Name, &x.Type, &enc); err != nil {
		return nil, err
	}
	b, err := s.seal.Open(enc, id)
	x.Payload = b
	return &x, err
}

// apns, Apple'ın bildirim sunucusuna MDM sertifikasıyla bağlanan istemcidir (HTTP/2).
func (s *svc) apns(ctx context.Context) (*http.Client, string, error) {
	x, err := s.connector(ctx, s.DB, "apple")
	if err != nil || x == nil {
		return nil, "", err
	}
	var pub struct{ Topic string }
	if err := json.Unmarshal(x.Public, &pub); err != nil {
		return nil, "", err
	}
	s.apple.mu.Lock()
	defer s.apple.mu.Unlock()
	if s.apple.hc == nil || !s.apple.from.Equal(x.Updated) {
		var sec appleSecret
		if err := json.Unmarshal(x.Secret, &sec); err != nil {
			return nil, "", err
		}
		pair, err := tls.X509KeyPair([]byte(sec.Cert), []byte(sec.Key))
		if err != nil {
			return nil, "", err
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
		if ca := s.Cfg["APNS_CA"]; ca != "" { // yalnızca sınamada: benzetilmiş APNs sunucusunun sertifikası
			cfg.RootCAs = x509.NewCertPool()
			cfg.RootCAs.AppendCertsFromPEM([]byte(ca))
		}
		s.apple.hc = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 10 * time.Minute}}
		s.apple.from = x.Updated
	}
	return s.apple.hc, pub.Topic, nil
}

// push, bekleyen komutu olan cihazları uyandırır. Telefon kapalıysa APNs iletiyi saklar; saatte bir yinelenir.
func (s *svc) push(ctx context.Context) error {
	hc, topic, err := s.apns(ctx)
	if err != nil || hc == nil {
		return err
	}
	rows, err := p.IntoAll[struct {
		ID    string `json:"id"`
		Token string `json:"push_token"`
		Magic string `json:"push_magic"`
	}](ctx, s.DB, `SELECT id,push_token,push_magic FROM mobile_devices d WHERE connector='apple' AND status='enrolled' AND push_token IS NOT NULL
		AND EXISTS (SELECT 1 FROM mobile_commands c WHERE c.device_id=d.id AND c.state IN ('queued','sent') AND (d.pushed_at IS NULL OR c.created_at>d.pushed_at OR d.pushed_at<now()-interval '1 hour')) ORDER BY pushed_at NULLS FIRST LIMIT 500`)
	if err != nil {
		return err
	}
	sem, wg := make(chan struct{}, 20), sync.WaitGroup{}
	for _, d := range rows {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			at := time.Now()
			gone, err := s.pushOne(ctx, hc, topic, d.Token, d.Magic)
			msg := ""
			if err != nil {
				msg = err.Error()
				s.Log.WarnContext(ctx, "APNs bildirimi gönderilemedi", "device", d.ID, "err", err)
			}
			q := "UPDATE mobile_devices SET pushed_at=$2, push_error=$3 WHERE id=$1"
			if gone {
				q = "UPDATE mobile_devices SET pushed_at=$2, push_error=$3, push_token=NULL WHERE id=$1"
			}
			if _, err := s.DB.Exec(ctx, q, d.ID, at, msg); err != nil && ctx.Err() == nil {
				s.Log.ErrorContext(ctx, "bildirim durumu yazılamadı", "err", err)
			}
		}()
	}
	wg.Wait()
	return nil
}

func (s *svc) pushOne(ctx context.Context, hc *http.Client, topic, token, magic string) (gone bool, err error) {
	b, _ := json.Marshal(map[string]string{"mdm": magic})
	req, err := http.NewRequestWithContext(ctx, "POST", s.Cfg.Str("APNS_URL", "https://api.push.apple.com")+"/3/device/"+token, bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", "mdm")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", fmt.Sprint(time.Now().Add(7*24*time.Hour).Unix()))
	r, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer r.Body.Close()
	if r.StatusCode == 200 {
		_, _ = io.Copy(io.Discard, r.Body)
		return false, nil
	}
	var e struct{ Reason string }
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&e)
	return r.StatusCode == 410 || e.Reason == "BadDeviceToken" || e.Reason == "Unregistered", fmt.Errorf("APNs %d %s", r.StatusCode, e.Reason)
}

// renewals, sertifikası 30 gün içinde dolacak cihazlara yenileme komutu koyar.
func (s *svc) renewals(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO mobile_commands(id,device_id,type,initiated_by) SELECT gen_random_uuid(),id,'renew','system' FROM mobile_devices d
		WHERE connector='apple' AND status='enrolled' AND cert_expires_at<now()+interval '30 days' AND NOT EXISTS (SELECT 1 FROM mobile_commands c WHERE c.device_id=d.id AND c.type='renew' AND (c.state IN ('queued','sent') OR c.updated_at>now()-interval '1 day'))`)
	return err
}
