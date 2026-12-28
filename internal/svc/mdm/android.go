package mdm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

// Android Enterprise, Google'ın Android Management API'si üzerinden yönetilir. Cihaz LMS'e değil Google'a bağlanır;
// LMS politika ve komutları Google'a yazar, cihaz durumunu belirli aralıklarla Google'dan okur.

type googleKey struct {
	Email    string `json:"client_email"`
	Key      string `json:"private_key"`
	TokenURI string `json:"token_uri"`
	Project  string `json:"project_id"`
}

type androidPub struct {
	Project    string `json:"project"`
	Account    string `json:"account"`
	Enterprise string `json:"enterprise,omitempty"`
	Signup     string `json:"signup,omitempty"`
	State      string `json:"state,omitempty"` // kurumsal kayıt dönüşünü doğrulayan tek kullanımlık değerin hash'i
	Until      int64  `json:"until,omitempty"`
}

type androidState struct {
	mu    sync.Mutex
	token string
	until time.Time
	from  time.Time
}

func (s *svc) androidConf(ctx context.Context, q p.Querier) (*googleKey, *androidPub, time.Time, error) {
	x, err := s.connector(ctx, q, "android")
	if err != nil || x == nil {
		return nil, nil, time.Time{}, err
	}
	var k googleKey
	var pub androidPub
	if err := errors.Join(json.Unmarshal(x.Secret, &k), json.Unmarshal(x.Public, &pub)); err != nil {
		return nil, nil, time.Time{}, err
	}
	return &k, &pub, x.Updated, nil
}

func parseKey(s string) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("özel anahtar okunamadı")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	r, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("RSA anahtar bekleniyor")
	}
	return r, nil
}

// googleToken, servis hesabının imzaladığı JWT ile erişim anahtarı alır (OAuth 2.0 JWT bearer).
func (s *svc) googleToken(ctx context.Context, k *googleKey, ver time.Time) (string, error) {
	s.android.mu.Lock()
	defer s.android.mu.Unlock()
	if s.android.token != "" && s.android.from.Equal(ver) && time.Now().Before(s.android.until) {
		return s.android.token, nil
	}
	key, err := parseKey(k.Key)
	if err != nil {
		return "", err
	}
	aud := s.Cfg.Str("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token")
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	now := time.Now()
	in := enc(dict{"alg": "RS256", "typ": "JWT"}) + "." + enc(dict{"iss": k.Email, "scope": "https://www.googleapis.com/auth/androidmanagement", "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	h := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {in + "." + base64.RawURLEncoding.EncodeToString(sig)}}
	req, err := http.NewRequestWithContext(ctx, "POST", aud, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, err := s.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var out struct {
		Token string `json:"access_token"`
		Exp   int    `json:"expires_in"`
		Err   string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&out); err != nil || r.StatusCode != 200 || out.Token == "" {
		if r.StatusCode >= 400 && r.StatusCode < 500 {
			return "", &googleError{r.StatusCode, out.Err}
		}
		return "", fmt.Errorf("Google girişi başarısız (%d): %s", r.StatusCode, out.Err)
	}
	s.android.token, s.android.from, s.android.until = out.Token, ver, now.Add(time.Duration(max(out.Exp-60, 30))*time.Second)
	return out.Token, nil
}

type googleError struct {
	Code int
	Msg  string
}

func (e *googleError) Error() string { return fmt.Sprintf("Google %d: %s", e.Code, e.Msg) }

func (s *svc) google(ctx context.Context, k *googleKey, ver time.Time, method, path string, q url.Values, in, out any) error {
	tok, err := s.googleToken(ctx, k, ver)
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := s.Cfg.Str("ANDROID_API_URL", "https://androidmanagement.googleapis.com") + "/v1/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode >= 300 {
		var e struct {
			Error struct{ Message string }
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&e)
		return &googleError{r.StatusCode, e.Error.Message}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(out)
}

// upstream, Google hatasını yöneticiye anlaşılır biçimde gösterir.
func upstream(err error) error {
	var e *googleError
	if errors.As(err, &e) {
		return p.Conflict("Google isteği kabul etmedi: " + e.Msg)
	}
	return p.Unavailable("Google'a ulaşılamadı: " + err.Error())
}

func (s *svc) androidRoutes() {
	a := s.App
	a.Write("PUT /api/v1/mdm/android", "mdm.manage", "mdm.android.configure", func(c *p.Ctx) (any, error) {
		var in struct {
			JSON string `json:"service_account_json"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		var k googleKey
		if json.Unmarshal([]byte(in.JSON), &k) != nil || k.Email == "" || k.Project == "" {
			return nil, p.Invalid("service_account_json", "Google Cloud'dan indirilen servis hesabı dosyası olmalı")
		}
		if _, err := parseKey(k.Key); err != nil {
			return nil, p.Invalid("service_account_json", "özel anahtar okunamadı")
		}
		pub := androidPub{Project: k.Project, Account: k.Email}
		if _, old, _, err := s.androidConf(c, c.DB()); err != nil {
			return nil, err
		} else if old != nil && old.Project == k.Project { // yalnızca anahtar yenileniyor
			pub.Enterprise = old.Enterprise
		}
		if _, err := s.googleToken(c, &k, time.Now()); err != nil {
			return nil, upstream(err)
		}
		c.Target("mobile_connector", p.NewID(), pub)
		return pub, s.saveConnector(c, c.DB(), "android", k, pub)
	})
	// Kurumsal kayıt: yönetici Google'ın sayfasında kurumun hesabıyla onaylar, Google bu adrese geri döner.
	a.Write("POST /api/v1/mdm/android/signup", "mdm.manage", "mdm.android.signup", func(c *p.Ctx) (any, error) {
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		k, pub, ver, err := s.androidConf(c, c.DB())
		if err != nil {
			return nil, err
		}
		if k == nil {
			return nil, p.Conflict("Önce Google servis hesabını ekleyin")
		}
		st := p.RandomToken(24)
		cb := strings.TrimSuffix(s.Cfg.Str("PUBLIC_URL", "https://lms.kurum.local"), "/") + "/api/v1/mdm/android/callback?state=" + st
		var out struct{ Name, URL string }
		if err := s.google(c, k, ver, "POST", "signupUrls", url.Values{"projectId": {k.Project}, "callbackUrl": {cb}}, nil, &out); err != nil {
			return nil, upstream(err)
		}
		pub.Signup, pub.State, pub.Until = out.Name, p.HashToken(st), time.Now().Add(time.Hour).Unix()
		if err := s.saveConnector(c, c.DB(), "android", k, pub); err != nil {
			return nil, err
		}
		return dict{"url": out.URL}, nil
	})
	a.Public("GET /api/v1/mdm/android/callback", func(c *p.Ctx) (any, error) {
		if !s.Limit(c, "mdm-callback:"+p.ClientIP(c.R), 20) {
			return nil, p.TooMany()
		}
		if _, err := c.Exec("SELECT 1 FROM mobile_connectors WHERE name='android' FOR UPDATE"); err != nil {
			return nil, err
		}
		k, pub, ver, err := s.androidConf(c, c.DB())
		if err != nil {
			return nil, err
		}
		tok := c.Q("enterpriseToken")
		if k == nil || pub.State == "" || p.HashToken(c.Q("state")) != pub.State || time.Now().Unix() > pub.Until || tok == "" {
			return nil, p.Unauthorized("Kayıt bağlantısı geçersiz ya da süresi dolmuş")
		}
		var ent struct{ Name string }
		if err := s.google(c, k, ver, "POST", "enterprises", url.Values{"projectId": {k.Project}, "signupUrlName": {pub.Signup}, "enterpriseToken": {tok}}, dict{"enterpriseDisplayName": org}, &ent); err != nil {
			return nil, upstream(err)
		}
		pub.Enterprise, pub.Signup, pub.State, pub.Until = ent.Name, "", "", 0
		if err := s.saveConnector(c, c.DB(), "android", k, pub); err != nil {
			return nil, err
		}
		w := c.Raw()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>LMS</title><p style='font:18px system-ui;margin:3em auto;max-width:28em'>"+html.EscapeString(s.Cfg.Tr("Android kurumsal kaydı tamamlandı. Bu sekmeyi kapatabilirsiniz."))+"</p>")
		return nil, nil
	})
}

// androidEnroll, cihaz için başlangıç politikasını yazar ve kayıt anahtarı ile QR içeriğini alır.
func (s *svc) androidEnroll(c *p.Ctx, id, owner string) (link, qr string, err error) {
	k, pub, ver, err := s.androidConf(c, c.DB())
	if err != nil {
		return "", "", err
	}
	if k == nil || pub.Enterprise == "" {
		return "", "", p.Conflict("Android kurumsal kaydı tamamlanmamış")
	}
	pol, err := androidPolicy(nil, "", owner == "company")
	if err != nil {
		return "", "", err
	}
	name := pub.Enterprise + "/policies/" + id
	if err := s.google(c, k, ver, "PATCH", name, nil, pol, nil); err != nil {
		return "", "", upstream(err)
	}
	usage := "PERSONAL_USAGE_DISALLOWED"
	if owner == "personal" {
		usage = "PERSONAL_USAGE_ALLOWED"
	}
	var out struct {
		Value string `json:"value"`
		QR    string `json:"qrCode"`
	}
	if err := s.google(c, k, ver, "POST", pub.Enterprise+"/enrollmentTokens", nil, dict{"policyName": name, "duration": "86400s", "oneTimeOnly": true, "additionalData": id, "allowPersonalUsage": usage}, &out); err != nil {
		return "", "", upstream(err)
	}
	return "https://enterprise.google.com/android/enroll?et=" + url.QueryEscape(out.Value), out.QR, nil
}

// androidCommands, kuyruktaki komutları Google'a iletir.
func (s *svc) androidCommands(ctx context.Context) error {
	rows, err := p.IntoAll[androidCmd](ctx, s.DB, "SELECT c.id,c.device_id,c.type,c.ref_id,coalesce(d.external_name,'') AS external_name,d.user_email,d.ownership FROM mobile_commands c JOIN mobile_devices d ON d.id=c.device_id WHERE d.connector='android' AND d.status='enrolled' AND c.state='queued' ORDER BY c.id LIMIT 200")
	if err != nil || len(rows) == 0 {
		return err
	}
	k, pub, ver, err := s.androidConf(ctx, s.DB)
	if err != nil || k == nil || pub.Enterprise == "" {
		return err
	}
	for _, x := range rows {
		op, done, err := s.androidRun(ctx, k, pub, ver, x)
		var ge *googleError
		if err != nil && !errors.As(err, &ge) && !isProblem(err) {
			return err // ağ hatası: komut kuyrukta kalır, sonraki turda denenir
		}
		if ge != nil && (ge.Code == 429 || ge.Code >= 500) {
			return err
		}
		if err := s.Tx(ctx, func(tx pgx.Tx) error {
			switch {
			case err != nil:
				_, e := tx.Exec(ctx, "UPDATE mobile_commands SET state='failed', result=$2::jsonb, updated_at=now() WHERE id=$1", x.ID, errJSON(err))
				return e
			case done:
				if _, e := tx.Exec(ctx, "UPDATE mobile_commands SET state='done', updated_at=now() WHERE id=$1", x.ID); e != nil {
					return e
				}
				if e := applied(ctx, tx, x.Device, x.Type, x.Ref, nil, nil); e != nil {
					return e
				}
			default:
				if _, e := tx.Exec(ctx, "UPDATE mobile_commands SET state='sent', operation=$2, updated_at=now() WHERE id=$1", x.ID, op); e != nil {
					return e
				}
			}
			return p.Emit(ctx, tx, p.TopicMDMUpdated, x.Device, dict{"device_id": x.Device, "compromised": false, "at": time.Now().UTC()})
		}); err != nil {
			return err
		}
	}
	return nil
}

type androidCmd struct {
	ID     string  `json:"id"`
	Device string  `json:"device_id"`
	Type   string  `json:"type"`
	Ref    *string `json:"ref_id"`
	Name   string  `json:"external_name"`
	Email  string  `json:"user_email"`
	Owner  string  `json:"ownership"`
}

func isProblem(err error) bool { var x *p.Problem; return errors.As(err, &x) }

func (s *svc) androidRun(ctx context.Context, k *googleKey, pub *androidPub, ver time.Time, x androidCmd) (op string, done bool, err error) {
	issue := func(body dict) (string, bool, error) {
		var out struct{ Name string }
		body["duration"] = "604800s" // telefon kapalıysa bir hafta bekler
		err := s.google(ctx, k, ver, "POST", x.Name+":issueCommand", nil, body, &out)
		return out.Name, false, err
	}
	switch x.Type {
	case "lock":
		return issue(dict{"type": "LOCK"})
	case "restart":
		return issue(dict{"type": "REBOOT"})
	case "clear_passcode":
		return issue(dict{"type": "RESET_PASSWORD", "newPassword": "", "resetPasswordFlags": []string{}})
	case "lost_on":
		return issue(dict{"type": "START_LOST_MODE", "startLostModeParams": dict{"lostMessage": dict{"defaultMessage": s.Cfg.Tr("Bu cihaz kayıp. Lütfen kurumun BT birimine ulaştırın.")}, "lostOrganization": dict{"defaultMessage": org}}})
	case "lost_off":
		return issue(dict{"type": "STOP_LOST_MODE", "stopLostModeParams": dict{}})
	case "wipe", "retire": // kişisel cihazda yalnızca iş profili, kurum cihazında bütün cihaz silinir
		err := s.google(ctx, k, ver, "DELETE", x.Name, url.Values{"wipeReasonMessage": {s.Cfg.Tr("Cihaz kurum yönetiminden çıkarıldı.")}}, nil, nil)
		var ge *googleError
		if errors.As(err, &ge) && ge.Code == 404 {
			err = nil
		}
		return "", true, err
	case "install_profile", "remove_profile", "install_app", "remove_app", "refresh":
		if x.Ref != nil { // istenen durum önce kaydedilir, politika tamamından yeniden üretilir
			kind := x.Type[strings.IndexByte(x.Type, '_')+1:]
			q := "INSERT INTO mobile_assignments(device_id,kind,ref_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING"
			if strings.HasPrefix(x.Type, "remove_") {
				q = "DELETE FROM mobile_assignments WHERE device_id=$1 AND kind=$2 AND ref_id=$3"
			}
			if _, err := s.DB.Exec(ctx, q, x.Device, kind, *x.Ref); err != nil {
				return "", false, err
			}
		}
		n, err := s.androidPush(ctx, k, pub, ver, x)
		return "policy:" + strconv.FormatInt(n, 10), false, err // cihaz bu sürümü uyguladığını bildirince tamamlanır
	}
	return "", false, p.Conflict("Bu komut Android'de yok")
}

// androidPush, cihazın politikasını atanmış profil ve uygulamalardan yeniden üretip yazar; yeni sürüm numarasını döndürür.
func (s *svc) androidPush(ctx context.Context, k *googleKey, pub *androidPub, ver time.Time, x androidCmd) (int64, error) {
	rows, err := s.DB.Query(ctx, `SELECT 'profile',f.id::text,f.name,f.type,'',f.payload_encrypted FROM mobile_assignments a JOIN mobile_profiles f ON f.id=a.ref_id WHERE a.kind='profile' AND a.device_id=$1 AND f.platform IN ('all','android')
		UNION ALL SELECT 'app',m.id::text,m.name,'',m.store_id,NULL FROM mobile_assignments a JOIN mobile_apps m ON m.id=a.ref_id WHERE a.kind='app' AND a.device_id=$1 AND m.platform='android' ORDER BY 1,2`, x.Device)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var items []assigned
	for rows.Next() {
		var it assigned
		var enc []byte
		if err := rows.Scan(&it.Kind, &it.ID, &it.Name, &it.Type, &it.Store, &enc); err != nil {
			return 0, err
		}
		if enc != nil {
			if it.Payload, err = s.seal.Open(enc, it.ID); err != nil {
				return 0, err
			}
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	pol, err := androidPolicy(items, x.Email, x.Owner == "company")
	if err != nil {
		return 0, err
	}
	var out struct {
		Version string `json:"version"`
	}
	if err := s.google(ctx, k, ver, "PATCH", pub.Enterprise+"/policies/"+x.Device, nil, pol, &out); err != nil {
		return 0, err
	}
	n, _ := strconv.ParseInt(out.Version, 10, 64)
	_, err = s.DB.Exec(ctx, "UPDATE mobile_devices SET policy_version=$2 WHERE id=$1", x.Device, n)
	return n, err
}

type androidDevice struct {
	Name      string                                              `json:"name"`
	State     string                                              `json:"state"`
	Policy    string                                              `json:"appliedPolicyName"`
	Version   string                                              `json:"appliedPolicyVersion"`
	Compliant bool                                                `json:"policyCompliant"`
	Data      string                                              `json:"enrollmentTokenData"`
	Seen      string                                              `json:"lastStatusReportTime"`
	Previous  []string                                            `json:"previousDeviceNames"`
	Hardware  struct{ Brand, Model, SerialNumber string }         `json:"hardwareInfo"`
	Software  struct{ AndroidVersion, SecurityPatchLevel string } `json:"softwareInfo"`
	Security  struct{ DevicePosture string }                      `json:"securityPosture"`
	NonComply []struct{ SettingName, NonComplianceReason string } `json:"nonComplianceDetails"`
}

// androidSync, cihaz listesini ve bekleyen işlemlerin sonucunu Google'dan okur.
func (s *svc) androidSync(ctx context.Context) error {
	k, pub, ver, err := s.androidConf(ctx, s.DB)
	if err != nil || k == nil || pub.Enterprise == "" {
		return err
	}
	seen := map[string]bool{}
	page := ""
	for {
		var out struct {
			Devices []androidDevice `json:"devices"`
			Next    string          `json:"nextPageToken"`
		}
		q := url.Values{"pageSize": {"100"}}
		if page != "" {
			q.Set("pageToken", page)
		}
		if err := s.google(ctx, k, ver, "GET", pub.Enterprise+"/devices", q, nil, &out); err != nil {
			return err
		}
		for _, d := range out.Devices {
			seen[d.Name] = true
			if err := s.androidSeen(ctx, d); err != nil {
				return err
			}
		}
		if page = out.Next; page == "" {
			break
		}
	}
	// Google'da artık olmayan cihaz: kullanıcı iş profilini kaldırmış ya da cihaz sıfırlanmış.
	rows, err := p.IntoAll[struct {
		ID   string `json:"id"`
		Name string `json:"external_name"`
	}](ctx, s.DB, "SELECT id,external_name FROM mobile_devices WHERE connector='android' AND status='enrolled' AND external_name IS NOT NULL")
	if err != nil {
		return err
	}
	for _, r := range rows {
		if !seen[r.Name] {
			if _, err := s.DB.Exec(ctx, "UPDATE mobile_devices SET status='retired' WHERE id=$1 AND status='enrolled'", r.ID); err != nil {
				return err
			}
		}
	}
	ops, err := p.IntoAll[struct {
		ID string `json:"id"`
		Op string `json:"operation"`
	}](ctx, s.DB, "SELECT c.id,c.operation FROM mobile_commands c JOIN mobile_devices d ON d.id=c.device_id WHERE d.connector='android' AND c.state='sent' AND c.operation LIKE 'enterprises/%' ORDER BY c.updated_at LIMIT 200")
	if err != nil {
		return err
	}
	for _, o := range ops {
		var r struct {
			Done  bool
			Error *struct{ Message string }
		}
		if err := s.google(ctx, k, ver, "GET", o.Op, nil, nil, &r); err != nil {
			return err
		}
		if !r.Done {
			continue
		}
		st, res := "done", "{}"
		if r.Error != nil {
			b, _ := json.Marshal(dict{"error": r.Error.Message})
			st, res = "failed", string(b)
		}
		if _, err := s.DB.Exec(ctx, "UPDATE mobile_commands SET state=$2, result=$3::jsonb, updated_at=now() WHERE id=$1 AND state='sent'", o.ID, st, res); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) androidSeen(ctx context.Context, d androidDevice) error {
	if !p.IsUUID(d.Data) {
		return nil // LMS'in kaydetmediği cihaz
	}
	bad := d.Security.DevicePosture == "POTENTIALLY_COMPROMISED"
	model := strings.TrimSpace(d.Hardware.Brand + " " + d.Hardware.Model)
	var seen *time.Time
	if t, err := time.Parse(time.RFC3339Nano, d.Seen); err == nil {
		seen = &t
	}
	det, _ := json.Marshal(dict{"state": d.State, "posture": d.Security.DevicePosture, "security_patch": d.Software.SecurityPatchLevel, "non_compliance": d.NonComply})
	st := "enrolled"
	if d.State == "DELETED" {
		st = "retired"
	}
	ver, _ := strconv.ParseInt(d.Version, 10, 64)
	return s.Tx(ctx, func(tx pgx.Tx) error {
		n, err := tx.Exec(ctx, `UPDATE mobile_devices SET status=CASE WHEN status IN ('wiped','retired') THEN status ELSE $3 END, external_name=$2, enroll_hash=NULL, os_version=$4, model=$5, serial_number=$6, compromised=$7, compliant=$8 AND NOT $7, last_seen_at=coalesce($9,last_seen_at,now()), details=$10::jsonb
			WHERE id=$1 AND connector='android' AND (external_name IS DISTINCT FROM $2 OR status IS DISTINCT FROM $3 OR os_version<>$4 OR model<>$5 OR serial_number<>$6 OR compromised<>$7 OR compliant<>($8 AND NOT $7) OR last_seen_at IS DISTINCT FROM $9 OR details<>$10::jsonb)`,
			d.Data, d.Name, st, d.Software.AndroidVersion, model, d.Hardware.SerialNumber, bad, d.Compliant, seen, string(det))
		if err != nil {
			return err
		}
		if d.Policy == "" || strings.HasSuffix(d.Policy, "/"+d.Data) {
			if _, err := tx.Exec(ctx, "UPDATE mobile_commands SET state='done', updated_at=now() WHERE device_id=$1 AND state='sent' AND operation LIKE 'policy:%' AND substr(operation,8)::bigint<=$2", d.Data, ver); err != nil {
				return err
			}
		}
		if n.RowsAffected() == 0 {
			return nil
		}
		return p.Emit(ctx, tx, p.TopicMDMUpdated, d.Data, dict{"device_id": d.Data, "compromised": bad, "at": time.Now().UTC()})
	})
}
