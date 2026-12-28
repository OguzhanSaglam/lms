// Package identity: yönetici kimliği, RBAC + kapsam, MFA, kayıt kodları ve cihaz sertifikaları.
package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kurum/lms/internal/pki"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "identity", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	key        ed25519.PrivateKey
	kid        string
	seal       *p.Sealer
	ca         *pki.CA
	oidc       *oidcClient
	accessTTL  time.Duration
	sessionTTL time.Duration
	certTTL    time.Duration
}

func initService(ctx context.Context, a *p.App) error {
	if err := a.Cfg.Need("JWT_SIGNING_KEY", "DATA_KEY", "CA_CERT", "CA_KEY"); err != nil {
		return err
	}
	seed, err := p.DeriveKey(a.Cfg["JWT_SIGNING_KEY"], "jwt")
	if err != nil {
		return err
	}
	s := &svc{App: a, key: ed25519.NewKeyFromSeed(seed), accessTTL: a.Cfg.Dur("ACCESS_TTL", 10*time.Minute),
		sessionTTL: a.Cfg.Dur("SESSION_TTL", 8*time.Hour), certTTL: a.Cfg.Dur("DEVICE_CERT_TTL", 365*24*time.Hour)}
	s.kid = p.KeyID(s.key.Public().(ed25519.PublicKey))
	if s.seal, err = a.Sealer("identity"); err != nil {
		return err
	}
	if s.ca, err = pki.LoadCA([]byte(a.Cfg["CA_CERT"]), []byte(a.Cfg["CA_KEY"])); err != nil {
		return err
	}
	if a.Cfg["OIDC_ISSUER_URL"] != "" && a.Cfg["OIDC_CLIENT_ID"] != "" {
		s.oidc = &oidcClient{issuer: strings.TrimSuffix(a.Cfg["OIDC_ISSUER_URL"], "/"), clientID: a.Cfg["OIDC_CLIENT_ID"], secret: a.Cfg["OIDC_CLIENT_SECRET"],
			redirect: a.Cfg.Str("PUBLIC_URL", "https://lms.kurum.local") + "/api/v1/auth/oidc/callback", http: a.HTTP}
	}
	if err := s.seedRoles(ctx); err != nil {
		return err
	}
	if err := s.bootstrap(ctx); err != nil {
		return err
	}
	s.authRoutes()
	s.adminRoutes()
	s.certRoutes()
	s.syncRoutes()
	a.On(p.TopicSessionRevoked, func(ctx context.Context, _ p.Querier, e *p.Event) error {
		var d struct {
			IDs []string `json:"session_ids"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return a.RevokeSessions(ctx, d.IDs)
	})
	a.On(p.TopicDecommissioned, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			DeviceID string `json:"device_id"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, "UPDATE device_certificates SET status='revoked', revoked_at=now(), reason='decommissioned' WHERE device_id=$1 AND status<>'revoked' AND not_after>now()", d.DeviceID); err != nil {
			return err
		}
		return p.Emit(ctx, q, p.TopicCertRevoked, d.DeviceID, map[string]string{"device_id": d.DeviceID, "reason": "decommissioned"})
	})
	a.Every("cleanup", 10*time.Minute, func(ctx context.Context) error {
		_, err := a.DB.Exec(ctx, "DELETE FROM sessions WHERE expires_at < now()")
		if err == nil {
			_, err = a.DB.Exec(ctx, "DELETE FROM auth_challenges WHERE expires_at < now()")
		}
		return err
	})
	return nil
}

func (s *svc) seedRoles(ctx context.Context) error {
	for code, d := range permissions {
		if _, err := s.DB.Exec(ctx, "INSERT INTO permissions VALUES($1,$2) ON CONFLICT (code) DO UPDATE SET description=excluded.description", code, d); err != nil {
			return err
		}
	}
	for _, r := range roleSeeds {
		var id string
		if err := s.DB.QueryRow(ctx, "INSERT INTO roles(id,name,description,is_system) VALUES($1,$2,$3,true) ON CONFLICT (name) DO UPDATE SET is_system=true RETURNING id", p.NewID(), r.name, r.desc).Scan(&id); err != nil {
			return err
		}
		if _, err := s.DB.Exec(ctx, "INSERT INTO role_permissions SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING", id, r.perms); err != nil {
			return err
		}
	}
	return nil
}

// bootstrap, yalnızca hiç kullanıcı yokken ilk global yöneticiyi oluşturur.
func (s *svc) bootstrap(ctx context.Context) error {
	email := strings.TrimSpace(s.Cfg["BOOTSTRAP_ADMIN_EMAIL"])
	var n int
	if err := s.DB.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n > 0 || email == "" {
		return err
	}
	src, hash := "oidc", ""
	if pw := s.Cfg["BOOTSTRAP_ADMIN_PASSWORD"]; pw != "" {
		if err := checkNewPassword(pw); err != nil {
			return err
		}
		src, hash = "local", hashPassword(pw)
	}
	id := p.NewID()
	if _, err := s.DB.Exec(ctx, "INSERT INTO users(id,email,display_name,source,password_hash) VALUES($1,$2,$2,$3,nullif($4,'')) ON CONFLICT DO NOTHING", id, email, src, hash); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, "INSERT INTO user_roles SELECT u.id, r.id, 'global', NULL FROM users u, roles r WHERE u.id=$1 AND r.name='admin'", id); err != nil {
		return err
	}
	s.Log.Info("ilk yönetici oluşturuldu", "email", email)
	return s.emitUser(ctx, s.DB, p.TopicUserCreated, id)
}

// emitUser, kullanıcı izdüşümünü yayımlar; ITSM teknisyen listesini buradan kurar.
func (s *svc) emitUser(ctx context.Context, q p.Querier, topic, id string) error {
	b, err := p.One(ctx, q, `SELECT u.id AS user_id, u.email, u.display_name, CASE WHEN u.deleted_at IS NULL THEN u.status ELSE 'disabled' END AS status,
		coalesce((SELECT jsonb_agg(DISTINCT rp.permission) FROM user_roles ur JOIN role_permissions rp USING (role_id) WHERE ur.user_id=u.id),'[]') AS permissions FROM users u WHERE u.id=$1`, id)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, topic, id, b)
}

func (s *svc) grants(ctx context.Context, q p.Querier, uid string) ([]p.Grant, error) {
	return p.IntoAll[p.Grant](ctx, q, `SELECT ur.scope_type AS s, coalesce(ur.scope_id::text,'') AS i, jsonb_agg(DISTINCT rp.permission) AS p
		FROM user_roles ur JOIN role_permissions rp USING (role_id) WHERE ur.user_id=$1 GROUP BY 1,2`, uid)
}

func (s *svc) signAccess(ctx context.Context, q p.Querier, uid, sid string) (string, error) {
	var u struct{ Email, Display_name string }
	if err := p.Into(ctx, q, &u, "SELECT email, display_name FROM users WHERE id=$1 AND status='active' AND deleted_at IS NULL", uid); err != nil {
		return "", p.Unauthorized("Hesap kapalı")
	}
	g, err := s.grants(ctx, q, uid)
	if err != nil {
		return "", err
	}
	now := time.Now()
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, p.Claims{Email: u.Email, Name: u.Display_name, Session: sid, Grants: g, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: p.TokenIssuer, Subject: uid, Audience: jwt.ClaimStrings{"lms"}, ID: p.NewID(), IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(s.accessTTL))}})
	t.Header["kid"] = s.kid
	return t.SignedString(s.key)
}

func checkNewPassword(pw string) error { // NIST 800-63B: uzunluk esaslı
	if n := len([]rune(pw)); n < 12 || n > 256 {
		return p.Invalid("password", "en az 12 karakter olmalı")
	}
	return nil
}

func (s *svc) adminRoutes() {
	s.Mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		pub := s.key.Public().(ed25519.PublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": s.kid, "x": base64.RawURLEncoding.EncodeToString(pub)}}})
	})
	s.Read("GET /api/v1/me", "", func(c *p.Ctx) (any, error) { return c.P, nil })
	s.Read("GET /api/v1/permissions", "identity.read", func(c *p.Ctx) (any, error) {
		d, err := c.Many("SELECT code AS id, code, description FROM permissions ORDER BY code")
		return p.Page{Data: d}, err
	})
	s.Read("GET /api/v1/roles", "identity.read", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT r.*, coalesce((SELECT jsonb_agg(permission ORDER BY permission) FROM role_permissions WHERE role_id=r.id),'[]') AS permissions FROM roles r WHERE true`).Page()
	})
	s.Write("POST /api/v1/roles", "identity.manage", "identity.role.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Permissions []string `json:"permissions"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Name) == "" {
			return nil, p.Invalid("name", "zorunlu")
		}
		if err := mayGrant(c, in.Permissions); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("role", id, in)
		if _, err := c.Exec("INSERT INTO roles(id,name,description) VALUES($1,$2,$3)", id, in.Name, in.Description); err != nil {
			return nil, err
		}
		if _, err := c.Exec("INSERT INTO role_permissions SELECT $1, unnest($2::text[])", id, in.Permissions); err != nil {
			return nil, err
		}
		c.Status(201)
		return map[string]string{"id": id}, c.Emit(p.TopicRoleChanged, id, map[string]string{"role_id": id})
	})
	s.Read("GET /api/v1/users", "identity.read", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT u.id,u.email,u.display_name,u.source,u.status,u.mfa_enabled,u.created_at,
			coalesce((SELECT jsonb_agg(jsonb_build_object('role_id',r.id,'name',r.name,'scope_type',ur.scope_type,'scope_id',ur.scope_id)) FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id),'[]') AS roles
			FROM users u WHERE u.deleted_at IS NULL`).Eq("status", "u.status").Search("search", "u.email", "u.display_name").Page()
	})
	s.Write("POST /api/v1/users", "identity.manage", "identity.user.create", s.createUser)
	s.Write("PATCH /api/v1/users/{id}", "identity.manage", "identity.user.update", s.updateUser)
	s.Write("DELETE /api/v1/users/{id}", "identity.manage", "identity.user.delete", func(c *p.Ctx) (any, error) {
		id, err := s.otherUser(c)
		if err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE users SET deleted_at=now(), status='disabled', updated_at=now() WHERE id=$1", id); err != nil {
			return nil, err
		}
		if err := s.closeSessions(c, c.DB(), "user_id=$1", id); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.emitUser(c, c.DB(), p.TopicUserDeleted, id)
	})
	s.Write("POST /api/v1/users/{id}/reset-mfa", "identity.manage", "identity.user.reset_mfa", func(c *p.Ctx) (any, error) {
		id, err := s.otherUser(c)
		if err != nil {
			return nil, err
		}
		for _, q := range []string{"DELETE FROM mfa_factors WHERE user_id=$1", "UPDATE users SET mfa_enabled=false WHERE id=$1"} {
			if _, err := c.Exec(q, id); err != nil {
				return nil, err
			}
		}
		return map[string]bool{"ok": true}, s.closeSessions(c, c.DB(), "user_id=$1", id)
	})
}

// closeSessions, koşula uyan oturumları siler; süresi dolmamış erişim token'ları da olayla birlikte iptal edilir.
func (s *svc) closeSessions(ctx context.Context, q p.Querier, where string, arg any) error {
	r, err := p.IntoAll[struct{ ID string }](ctx, q, "DELETE FROM sessions WHERE "+where+" RETURNING id", arg)
	if err != nil || len(r) == 0 {
		return err
	}
	ids := make([]string, len(r))
	for i, x := range r {
		ids[i] = x.ID
	}
	return p.Emit(ctx, q, p.TopicSessionRevoked, ids[0], map[string]any{"session_ids": ids})
}

// mayGrant, kullanıcının kendinde olmayan bir yetkiyi başkasına vermesini engeller.
func mayGrant(c *p.Ctx, perms []string) error {
	for _, x := range perms {
		if all, _, _ := c.P.Scopes(x); !all {
			return p.Forbidden("Sizde olmayan bir yetkiyi veremezsiniz: " + x)
		}
	}
	return nil
}

func (s *svc) otherUser(c *p.Ctx) (string, error) {
	id, err := c.ID("id")
	if err != nil {
		return "", err
	}
	c.Target("user", id, nil)
	if err := c.RequireGlobal(); err != nil {
		return "", err
	}
	if id == c.P.ID {
		return "", p.Conflict("Bu işlem kendi hesabınıza uygulanamaz")
	}
	var perms []string
	if err := c.DB().QueryRow(c, "SELECT coalesce(array_agg(rp.permission),'{}') FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id LEFT JOIN role_permissions rp USING (role_id) WHERE u.id=$1 AND u.deleted_at IS NULL AND rp.permission IS NOT NULL", id).Scan(&perms); err != nil {
		return "", err
	}
	return id, mayGrant(c, perms)
}

type roleIn struct {
	RoleID    string  `json:"role_id"`
	ScopeType string  `json:"scope_type"`
	ScopeID   *string `json:"scope_id"`
}

func (s *svc) setRoles(c *p.Ctx, uid string, roles []roleIn) error {
	if _, err := c.Exec("DELETE FROM user_roles WHERE user_id=$1", uid); err != nil {
		return err
	}
	for _, r := range roles {
		if (r.ScopeType == p.ScopeGlobal) != (r.ScopeID == nil) || !slices.Contains([]string{"global", "site", "group"}, r.ScopeType) {
			return p.Invalid("roles", "kapsam ve kapsam kimliği uyumsuz")
		}
		var perms []string
		if err := c.DB().QueryRow(c, "SELECT coalesce(array_agg(permission),'{}') FROM role_permissions WHERE role_id=$1", r.RoleID).Scan(&perms); err != nil {
			return err
		}
		if err := mayGrant(c, perms); err != nil {
			return err
		}
		if _, err := c.Exec("INSERT INTO user_roles VALUES($1,$2,$3,$4)", uid, r.RoleID, r.ScopeType, r.ScopeID); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) createUser(c *p.Ctx) (any, error) {
	var in struct {
		Email       string   `json:"email"`
		DisplayName string   `json:"display_name"`
		Password    string   `json:"password"`
		Roles       []roleIn `json:"roles"`
	}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	if err := c.RequireGlobal(); err != nil {
		return nil, err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if at := strings.IndexByte(in.Email, '@'); at < 1 || at == len(in.Email)-1 {
		return nil, p.Invalid("email", "geçerli bir e-posta girin")
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		return nil, p.Invalid("display_name", "zorunlu")
	}
	src, hash := "oidc", ""
	if in.Password != "" {
		if err := checkNewPassword(in.Password); err != nil {
			return nil, err
		}
		src, hash = "local", hashPassword(in.Password)
	}
	id := p.NewID()
	c.Target("user", id, map[string]any{"email": in.Email, "roles": in.Roles})
	if _, err := c.Exec("INSERT INTO users(id,email,display_name,source,password_hash) VALUES($1,$2,$3,$4,nullif($5,''))", id, in.Email, in.DisplayName, src, hash); err != nil {
		return nil, err
	}
	if err := s.setRoles(c, id, in.Roles); err != nil {
		return nil, err
	}
	c.Status(201)
	return map[string]string{"id": id}, s.emitUser(c, c.DB(), p.TopicUserCreated, id)
}

func (s *svc) updateUser(c *p.Ctx) (any, error) {
	id, err := s.otherUser(c)
	if err != nil {
		return nil, err
	}
	var in struct {
		DisplayName *string   `json:"display_name"`
		Status      *string   `json:"status"`
		Password    *string   `json:"password"`
		Roles       *[]roleIn `json:"roles"`
	}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	c.Target("user", id, map[string]any{"display_name": in.DisplayName, "status": in.Status, "password_changed": in.Password != nil, "roles": in.Roles})
	var hash *string
	if in.Password != nil {
		if err := checkNewPassword(*in.Password); err != nil {
			return nil, err
		}
		h := hashPassword(*in.Password)
		hash = &h
	}
	if _, err := c.Exec("UPDATE users SET display_name=coalesce($2,display_name), status=coalesce($3,status), password_hash=coalesce($4,password_hash), updated_at=now() WHERE id=$1", id, in.DisplayName, in.Status, hash); err != nil {
		return nil, err
	}
	if in.Roles != nil {
		if err := s.setRoles(c, id, *in.Roles); err != nil {
			return nil, err
		}
	}
	if in.Status != nil && *in.Status == "disabled" || hash != nil || in.Roles != nil { // yetki değişikliği hemen etkili olsun
		if err := s.closeSessions(c, c.DB(), "user_id=$1", id); err != nil {
			return nil, err
		}
	}
	return map[string]bool{"ok": true}, s.emitUser(c, c.DB(), p.TopicUserUpdated, id)
}

// ---- Kayıt kodları ve cihaz sertifikaları ----

func (s *svc) certRoutes() {
	s.Read("GET /api/v1/enrollments", "endpoint.enroll", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT id,code_hint,site_id,kind,max_uses,uses,expires_at,created_by_email,created_at,
			CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN uses>=max_uses THEN 'used' WHEN expires_at<now() THEN 'expired' ELSE 'active' END AS state FROM enrollment_tokens WHERE true`).Scope("site_id", "").Page()
	})
	s.Write("POST /api/v1/enrollments", "endpoint.enroll", "endpoint.enrollment.create", func(c *p.Ctx) (any, error) {
		in := struct {
			SiteID     string `json:"site_id"`
			Kind       string `json:"kind"`
			MaxUses    int    `json:"max_uses"`
			ValidHours int    `json:"valid_hours"`
		}{Kind: pki.KindDevice, MaxUses: 1, ValidHours: 24}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if !p.IsUUID(in.SiteID) {
			return nil, p.Invalid("site_id", "şube seçin")
		}
		if in.ValidHours < 1 || in.ValidHours > 720 {
			return nil, p.Invalid("valid_hours", "1 ile 720 arasında olmalı")
		}
		if err := c.RequireScope(in.SiteID, nil); err != nil {
			return nil, err
		}
		id, code, exp := p.NewID(), newEnrollCode(), time.Now().Add(time.Duration(in.ValidHours)*time.Hour).UTC()
		c.Target("enrollment", id, in)
		if _, err := c.Exec("INSERT INTO enrollment_tokens(id,code_hash,code_hint,site_id,kind,max_uses,expires_at,created_by,created_by_email) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
			id, p.HashToken(normCode(code)), code[:4]+"…", in.SiteID, in.Kind, in.MaxUses, exp, c.P.ID, c.P.Email); err != nil {
			return nil, err
		}
		c.Status(201)
		return map[string]any{"id": id, "code": code, "expires_at": exp, "agent_url": s.Cfg.Str("AGENT_PUBLIC_URL", "https://agent.kurum.local"), "ca_pem": s.Cfg["CA_CERT"]}, nil
	})
	s.Write("POST /api/v1/enrollments/{id}/revoke", "endpoint.enroll", "endpoint.enrollment.revoke", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("enrollment", id, nil)
		var site string
		if err := c.DB().QueryRow(c, "UPDATE enrollment_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL RETURNING site_id", id).Scan(&site); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, c.RequireScope(site, nil)
	})

	// Kod kullanımı ve sertifika üretimi tek transaction'dır; eşzamanlı istekler kod sınırını aşamaz.
	s.Internal("POST /internal/v1/certificates", func(c *p.Ctx) (any, error) {
		var in struct {
			Code     string   `json:"code"`
			DeviceID string   `json:"device_id"`
			Hosts    []string `json:"hosts"`
			CSR      string   `json:"csr_pem"`
			Site     string   `json:"expected_site_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		var tok struct{ ID, Site_id, Kind string }
		if err := c.Into(&tok, `UPDATE enrollment_tokens SET uses=uses+1 WHERE code_hash=$1 AND uses<max_uses AND expires_at>now() AND revoked_at IS NULL RETURNING id,site_id,kind`, p.HashToken(normCode(in.Code))); err != nil {
			if pr, internal := p.AsProblem(err); !internal && pr.Status == 404 {
				return nil, p.Forbidden("Kayıt kodu geçersiz, süresi dolmuş ya da kullanılmış")
			}
			return nil, err
		}
		if in.Site != "" && in.Site != tok.Site_id { // transaction geri alınır, kod harcanmaz
			return nil, p.Conflict("Seri numarası başka bir şubede kayıtlı")
		}
		out, err := s.issue(c, in.DeviceID, tok.Kind, in.Hosts, in.CSR, &tok.ID)
		if err != nil {
			return nil, err
		}
		out["site_id"], out["kind"] = tok.Site_id, tok.Kind
		return out, nil
	})
	s.Internal("POST /internal/v1/certificates/renew", func(c *p.Ctx) (any, error) {
		var in struct {
			DeviceID string `json:"device_id"`
			Serial   string `json:"serial"`
			CSR      string `json:"csr_pem"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.CSR == "" {
			return nil, p.Invalid("csr_pem", "zorunlu")
		}
		var kind string
		if err := c.DB().QueryRow(c, "UPDATE device_certificates SET status='superseded' WHERE serial=$1 AND device_id=$2 AND status='active' RETURNING kind", in.Serial, in.DeviceID).Scan(&kind); err != nil {
			return nil, p.Forbidden("Sertifika yenilenemez")
		}
		return s.issue(c, in.DeviceID, kind, nil, in.CSR, nil)
	})
	s.Internal("POST /internal/v1/certificates/revoke", func(c *p.Ctx) (any, error) {
		var in struct {
			DeviceID string `json:"device_id"`
			Except   string `json:"except_serial"`
			Reason   string `json:"reason"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE device_certificates SET status='revoked', revoked_at=now(), reason=$3 WHERE device_id=$1 AND serial<>$2 AND status<>'revoked' AND not_after>now()", in.DeviceID, in.Except, in.Reason); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, c.Emit(p.TopicCertRevoked, in.DeviceID, map[string]string{"device_id": in.DeviceID, "reason": in.Reason})
	})
	s.Internal("GET /internal/v1/crl", func(c *p.Ctx) (any, error) {
		rows, err := p.IntoAll[struct {
			Serial     string    `json:"serial"`
			Revoked_at time.Time `json:"revoked_at"`
		}](c, c.DB(), "SELECT serial, revoked_at FROM device_certificates WHERE status='revoked' AND not_after>now()")
		if err != nil {
			return nil, err
		}
		var num int64
		if err := c.DB().QueryRow(c, "SELECT nextval('crl_number')").Scan(&num); err != nil {
			return nil, err
		}
		list := make([]x509.RevocationListEntry, 0, len(rows))
		for _, r := range rows {
			if n, ok := new(big.Int).SetString(r.Serial, 16); ok {
				list = append(list, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.Revoked_at})
			}
		}
		der, err := s.ca.CRL(list, num, 24*time.Hour)
		return map[string]any{"crl": der}, err
	})
}

func (s *svc) issue(c *p.Ctx, deviceID, kind string, hosts []string, csr string, enrollID *string) (map[string]any, error) {
	if !p.IsUUID(deviceID) {
		return nil, p.Invalid("device_id", "geçersiz")
	}
	out := map[string]any{"device_id": deviceID}
	var pub any
	if csr != "" {
		r, err := pki.ParseCSR([]byte(csr))
		if err != nil {
			return nil, p.Invalid("csr_pem", "imzası doğrulanamadı")
		}
		pub = r.PublicKey
		if hosts == nil {
			hosts = r.DNSNames
			for _, ip := range r.IPAddresses {
				hosts = append(hosts, ip.String())
			}
		}
	} else { // CSR göndermeyen istemci için sözleşmedeki davranış
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		kp, err := pki.KeyPEM(k)
		if err != nil {
			return nil, err
		}
		pub, out["private_key_pem"] = &k.PublicKey, string(kp)
	}
	cert, certPEM, err := s.ca.Issue(pub, deviceID, kind, hosts, s.certTTL)
	if err != nil {
		return nil, err
	}
	serial := cert.SerialNumber.Text(16)
	if _, err := c.Exec("INSERT INTO device_certificates(serial,device_id,kind,enrollment_id,not_before,not_after) VALUES($1,$2,$3,$4,$5,$6)", serial, deviceID, kind, enrollID, cert.NotBefore, cert.NotAfter); err != nil {
		return nil, err
	}
	out["certificate_pem"], out["ca_pem"], out["serial"], out["not_after"] = string(certPEM), string(s.ca.PEM), serial, cert.NotAfter
	return out, nil
}
