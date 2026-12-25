package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	p "github.com/kurum/lms/internal/platform"
)

const refreshCookie = "lms_refresh"

func (s *svc) setCookie(w http.ResponseWriter, name, v, path string, same http.SameSite, ttl time.Duration) {
	c := &http.Cookie{Name: name, Value: v, Path: path, HttpOnly: true, Secure: !s.Cfg.Bool("COOKIE_INSECURE", false), SameSite: same, MaxAge: int(ttl.Seconds())}
	if v == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func (s *svc) challenge(ctx context.Context, q p.Querier, kind string, uid *string, data string, ttl time.Duration) (string, error) {
	t := p.RandomToken(32)
	_, err := q.Exec(ctx, "INSERT INTO auth_challenges(hash,kind,user_id,data,expires_at) VALUES($1,$2,$3,$4,$5)", p.HashToken(t), kind, uid, data, time.Now().Add(ttl))
	return t, err
}

// openSession, oturum açar; yenileme token'ı yalnızca HttpOnly çerezde taşınır.
func (s *svc) openSession(c *p.Ctx, uid string) (any, error) {
	id, tok := p.NewID(), p.RandomToken(32)
	ua := c.R.UserAgent()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	if _, err := c.Exec("INSERT INTO sessions(id,user_id,refresh_hash,expires_at,ip,user_agent) VALUES($1,$2,$3,$4,$5,$6)", id, uid, p.HashToken(tok), time.Now().Add(s.sessionTTL), p.ClientIP(c.R), ua); err != nil {
		return nil, err
	}
	at, err := s.signAccess(c, c.DB(), uid, id)
	if err != nil {
		return nil, err
	}
	if err := s.authEvent(c, uid, "identity.login", "success"); err != nil {
		return nil, err
	}
	s.setCookie(c.W, refreshCookie, tok, "/api/v1/auth", http.SameSiteStrictMode, s.sessionTTL)
	return map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(s.accessTTL.Seconds())}, nil
}

func (s *svc) authEvent(c *p.Ctx, actor, action, outcome string) error {
	return p.Emit(c, s.DB, p.TopicAudit, actor, map[string]any{"actor_id": actor, "actor_email": s.emailOf(c, actor), "action": action, "outcome": outcome, "target_type": "session", "ip": p.ClientIP(c.R), "service": "identity"})
}

func (s *svc) emailOf(ctx context.Context, id string) (e string) {
	if !p.IsUUID(id) {
		return id
	}
	_ = s.DB.QueryRow(ctx, "SELECT email FROM users WHERE id=$1", id).Scan(&e)
	return e
}

func (s *svc) authRoutes() {
	s.Public("GET /api/v1/auth/config", func(c *p.Ctx) (any, error) {
		return map[string]bool{"oidc": s.oidc != nil, "local": true}, nil
	})

	s.Public("POST /api/v1/auth/login", func(c *p.Ctx) (any, error) {
		var in struct{ Email, Password string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		in.Email = strings.ToLower(strings.TrimSpace(in.Email))
		if !s.Limit(c, "login-ip:"+p.ClientIP(c.R), s.Cfg.Int("LOGIN_LIMIT_IP", 30)) || !s.Limit(c, "login-user:"+in.Email, 8) {
			return nil, p.TooMany()
		}
		var u struct{ ID, Source, Password_hash, External_id string }
		err := c.Into(&u, "SELECT id, source, coalesce(password_hash,'') AS password_hash, coalesce(external_id,'') AS external_id FROM users WHERE lower(email)=$1 AND status='active' AND deleted_at IS NULL", in.Email)
		ok := false
		if err == nil && u.Source == "ad" {
			ok = s.ldapLogin(c, u.External_id, in.Password)
		} else {
			ok = checkPassword(u.Password_hash, in.Password) && err == nil
		}
		if !ok {
			if e := s.authEvent(c, in.Email, "identity.login", "failure"); e != nil {
				return nil, e
			}
			return nil, p.Unauthorized("E-posta ya da parola hatalı")
		}
		return s.requireMFA(c, u.ID)
	})

	s.Public("POST /api/v1/auth/mfa", func(c *p.Ctx) (any, error) {
		var in struct{ Challenge, Code string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		h := p.HashToken(in.Challenge)
		// Deneme sayacı ayrı yazılır; hatalı kodda transaction geri alınsa bile sayaç artar.
		var uid string
		if err := s.DB.QueryRow(c, "UPDATE auth_challenges SET attempts=attempts+1 WHERE hash=$1 AND kind='mfa' AND expires_at>now() AND attempts<5 RETURNING user_id", h).Scan(&uid); err != nil {
			return nil, p.Unauthorized("Doğrulama süresi doldu, yeniden giriş yapın")
		}
		var enc []byte
		var last int64
		if err := c.DB().QueryRow(c, "SELECT secret_encrypted,last_step FROM mfa_factors WHERE user_id=$1 FOR UPDATE", uid).Scan(&enc, &last); err != nil {
			return nil, err
		}
		sec, err := s.seal.Open(enc, uid)
		if err != nil {
			return nil, err
		}
		step, ok := checkTOTP(string(sec), in.Code, last)
		if !ok {
			if e := s.authEvent(c, uid, "identity.mfa", "failure"); e != nil {
				return nil, e
			}
			return nil, p.Unauthorized("Kod hatalı ya da süresi dolmuş")
		}
		if _, err := c.Exec("UPDATE mfa_factors SET last_step=$2, verified_at=coalesce(verified_at,now()) WHERE user_id=$1", uid, step); err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE users SET mfa_enabled=true WHERE id=$1", uid); err != nil {
			return nil, err
		}
		if _, err := c.Exec("DELETE FROM auth_challenges WHERE hash=$1", h); err != nil {
			return nil, err
		}
		return s.openSession(c, uid)
	})

	s.Public("POST /api/v1/auth/refresh", func(c *p.Ctx) (any, error) {
		ck, err := c.R.Cookie(refreshCookie)
		if err != nil || c.R.Header.Get("X-Requested-With") != "lms" {
			return nil, p.Unauthorized("Oturum yok")
		}
		h := p.HashToken(ck.Value)
		var sess struct {
			ID, User_id string
			Current     bool
			Fresh       bool
		}
		if err := c.Into(&sess, "SELECT id,user_id,refresh_hash=$1 AS current, rotated_at>now()-interval '30 seconds' AS fresh FROM sessions WHERE (refresh_hash=$1 OR previous_hash=$1) AND expires_at>now() FOR UPDATE", h); err != nil {
			s.setCookie(c.W, refreshCookie, "", "/api/v1/auth", http.SameSiteStrictMode, 0)
			return nil, p.Unauthorized("Oturum süresi doldu")
		}
		if !sess.Current && !sess.Fresh { // eski token yeniden kullanıldı: çalınmış say, oturumu kapat
			if err := s.closeSessions(c, c.DB(), "id=$1", sess.ID); err != nil {
				return nil, err
			}
			if err := p.Emit(c, c.DB(), p.TopicAudit, sess.User_id, map[string]any{"actor_id": sess.User_id, "actor_email": s.emailOf(c, sess.User_id), "action": "identity.session.token_reuse", "outcome": "denied", "target_type": "session", "target_id": sess.ID, "ip": p.ClientIP(c.R), "service": "identity"}); err != nil {
				return nil, err
			}
			s.setCookie(c.W, refreshCookie, "", "/api/v1/auth", http.SameSiteStrictMode, 0)
			c.Status(401)
			return p.Unauthorized("Oturum güvenlik nedeniyle kapatıldı"), nil // commit edilsin
		}
		if sess.Current {
			tok := p.RandomToken(32)
			if _, err := c.Exec("UPDATE sessions SET previous_hash=refresh_hash, refresh_hash=$2, rotated_at=now() WHERE id=$1", sess.ID, p.HashToken(tok)); err != nil {
				return nil, err
			}
			s.setCookie(c.W, refreshCookie, tok, "/api/v1/auth", http.SameSiteStrictMode, s.sessionTTL)
		}
		at, err := s.signAccess(c, c.DB(), sess.User_id, sess.ID)
		return map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(s.accessTTL.Seconds())}, err
	})

	s.Public("POST /api/v1/auth/logout", func(c *p.Ctx) (any, error) {
		if ck, err := c.R.Cookie(refreshCookie); err == nil {
			if err := s.closeSessions(c, c.DB(), "$1 IN (refresh_hash,previous_hash)", p.HashToken(ck.Value)); err != nil {
				return nil, err
			}
		}
		s.setCookie(c.W, refreshCookie, "", "/api/v1/auth", http.SameSiteStrictMode, 0)
		return map[string]bool{"ok": true}, nil
	})

	if s.oidc == nil {
		return
	}
	s.Public("GET /api/v1/auth/oidc/start", func(c *p.Ctx) (any, error) {
		if !s.Limit(c, "oidc:"+p.ClientIP(c.R), 60) {
			return nil, p.TooMany()
		}
		nonce, verifier := p.RandomToken(24), p.RandomToken(48)
		state, err := s.challenge(c, c.DB(), "oidc", nil, nonce+"|"+verifier, 10*time.Minute)
		if err != nil {
			return nil, err
		}
		u, err := s.oidc.authURL(c, state, nonce, verifier)
		if err != nil {
			return nil, err
		}
		s.setCookie(c.W, "lms_oidc", state, "/api/v1/auth/oidc", http.SameSiteLaxMode, 10*time.Minute)
		c.After(func() { http.Redirect(c.Raw(), c.R, u, http.StatusFound) })
		return nil, nil
	})
	s.Public("GET /api/v1/auth/oidc/callback", func(c *p.Ctx) (any, error) {
		ck, err := c.R.Cookie("lms_oidc")
		if err != nil || ck.Value == "" || ck.Value != c.Q("state") {
			return nil, p.Unauthorized("Giriş isteği bu tarayıcıda başlatılmadı")
		}
		var data string
		if err := c.DB().QueryRow(c, "DELETE FROM auth_challenges WHERE hash=$1 AND kind='oidc' AND expires_at>now() RETURNING data", p.HashToken(ck.Value)).Scan(&data); err != nil {
			return nil, p.Unauthorized("Giriş isteğinin süresi doldu")
		}
		nonce, verifier, _ := strings.Cut(data, "|")
		cl, err := s.oidc.exchange(c, c.Q("code"), verifier, nonce)
		if err != nil {
			s.Log.WarnContext(c, "oidc doğrulaması başarısız", "err", err)
			return nil, p.Unauthorized("Kurumsal giriş doğrulanamadı")
		}
		if s.Cfg.Str("OIDC_MFA", "idp") == "amr" && !cl.hasMFA() {
			return nil, p.Forbidden("Kurumsal hesabınızda iki adımlı doğrulama gerekli")
		}
		ext := s.oidc.issuer + "|" + cl.Subject
		var uid string
		// Hesap önce dış kimlikle bulunur; e-posta yalnızca yöneticinin önceden açtığı OIDC hesabının ilk girişinde eşlenir.
		if err := c.DB().QueryRow(c, `UPDATE users SET external_id=$1, updated_at=now() WHERE id=(SELECT id FROM users WHERE source='oidc' AND status='active' AND deleted_at IS NULL
			AND (external_id=$1 OR (external_id IS NULL AND lower(email)=lower($2))) ORDER BY external_id NULLS LAST LIMIT 1) RETURNING id`, ext, cl.mail()).Scan(&uid); err != nil {
			return nil, p.Forbidden("Bu kurumsal hesap konsolda tanımlı değil. Yöneticinizden hesap açmasını isteyin.")
		}
		if _, err := s.openSession(c, uid); err != nil {
			return nil, err
		}
		s.setCookie(c.W, "lms_oidc", "", "/api/v1/auth/oidc", http.SameSiteLaxMode, 0)
		c.After(func() { http.Redirect(c.Raw(), c.R, "/", http.StatusFound) })
		return nil, nil
	})
}

// requireMFA, parola doğrulandıktan sonra ikinci adımı başlatır; ilk girişte TOTP kaydı zorunludur.
func (s *svc) requireMFA(c *p.Ctx, uid string) (any, error) {
	ch, err := s.challenge(c, c.DB(), "mfa", &uid, "", 5*time.Minute)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"mfa_required": true, "challenge": ch}
	var ok bool
	if err := c.DB().QueryRow(c, "SELECT EXISTS(SELECT 1 FROM mfa_factors WHERE user_id=$1 AND verified_at IS NOT NULL)", uid).Scan(&ok); err != nil || ok {
		return out, err
	}
	sec := newTOTPSecret()
	if _, err := c.Exec("INSERT INTO mfa_factors(user_id,secret_encrypted) VALUES($1,$2) ON CONFLICT (user_id) DO UPDATE SET secret_encrypted=excluded.secret_encrypted, last_step=0", uid, s.seal.Seal([]byte(sec), uid)); err != nil {
		return nil, err
	}
	out["enroll"], out["secret"] = true, sec
	out["otpauth_url"] = "otpauth://totp/LMS:" + url.PathEscape(s.emailOf(c, uid)) + "?secret=" + sec + "&issuer=LMS"
	return out, nil
}

// ---- OIDC istemcisi (authorization code + PKCE) ----

type oidcClient struct {
	issuer, clientID, secret, redirect string
	http                               *http.Client

	mu   sync.Mutex
	disc struct {
		Issuer  string `json:"issuer"`
		Auth    string `json:"authorization_endpoint"`
		Token   string `json:"token_endpoint"`
		JWKS    string `json:"jwks_uri"`
		fetched time.Time
	}
	keys map[string]crypto.PublicKey
}

func (o *oidcClient) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	r, err := o.http.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("%s: %d", u, r.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func (o *oidcClient) discover(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.disc.fetched) < time.Hour {
		return nil
	}
	if err := o.getJSON(ctx, o.issuer+"/.well-known/openid-configuration", &o.disc); err != nil {
		return p.Unavailable("Kimlik sağlayıcıya ulaşılamıyor")
	}
	if strings.TrimSuffix(o.disc.Issuer, "/") != o.issuer {
		return errors.New("issuer uyuşmuyor: " + o.disc.Issuer)
	}
	o.disc.fetched, o.keys = time.Now(), nil
	return nil
}

func (o *oidcClient) authURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	if err := o.discover(ctx); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {o.clientID}, "redirect_uri": {o.redirect}, "scope": {"openid email profile"}, "state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"}}
	return o.disc.Auth + "?" + q.Encode(), nil
}

type idClaims struct {
	Nonce string   `json:"nonce"`
	Email string   `json:"email"`
	UPN   string   `json:"preferred_username"`
	AMR   []string `json:"amr"`
	jwt.RegisteredClaims
}

func (c *idClaims) mail() string {
	if c.Email != "" {
		return c.Email
	}
	return c.UPN
}
func (c *idClaims) hasMFA() bool {
	for _, a := range c.AMR {
		if a == "mfa" || a == "otp" || a == "hwk" {
			return true
		}
	}
	return false
}

func (o *oidcClient) exchange(ctx context.Context, code, verifier, nonce string) (*idClaims, error) {
	if code == "" {
		return nil, errors.New("code yok")
	}
	if err := o.discover(ctx); err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.redirect}, "client_id": {o.clientID}, "code_verifier": {verifier}}
	if o.secret != "" {
		form.Set("client_secret", o.secret)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", o.disc.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, err := o.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&tok); err != nil || tok.IDToken == "" {
		return nil, fmt.Errorf("token yanıtı: %d %s", r.StatusCode, tok.Error)
	}
	var cl idClaims
	if _, err := jwt.ParseWithClaims(tok.IDToken, &cl, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return o.key(ctx, kid)
	}, jwt.WithValidMethods([]string{"RS256", "ES256", "PS256"}), jwt.WithIssuer(o.disc.Issuer), jwt.WithAudience(o.clientID), jwt.WithExpirationRequired(), jwt.WithLeeway(time.Minute)); err != nil {
		return nil, err
	}
	if cl.Nonce != nonce || cl.Subject == "" {
		return nil, errors.New("nonce uyuşmuyor")
	}
	return &cl, nil
}

func (o *oidcClient) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if k, ok := o.keys[kid]; ok {
		return k, nil
	}
	var set struct {
		Keys []struct{ Kty, Kid, Crv, N, E, X, Y string }
	}
	if err := o.getJSON(ctx, o.disc.JWKS, &set); err != nil {
		return nil, err
	}
	o.keys = map[string]crypto.PublicKey{}
	num := func(s string) *big.Int {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		return new(big.Int).SetBytes(b)
	}
	for _, k := range set.Keys {
		switch {
		case k.Kty == "RSA":
			if n := num(k.N); n.BitLen() >= 2048 {
				o.keys[k.Kid] = &rsa.PublicKey{N: n, E: int(num(k.E).Int64())}
			}
		case k.Kty == "EC" && k.Crv == "P-256":
			o.keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: num(k.X), Y: num(k.Y)}
		}
	}
	if k, ok := o.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("bilinmeyen kid")
}
