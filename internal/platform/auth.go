package platform

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/redis/go-redis/v9"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	ScopeGlobal = "global"
	ScopeSite   = "site"
	ScopeGroup  = "group"
)

// Grant, belirli bir kapsamda (global/site/group) verilen yetkilerdir.
type Grant struct {
	Scope string   `json:"s"`
	ID    string   `json:"i,omitempty"`
	Perms []string `json:"p"`
}

func (g Grant) has(perm string) bool {
	return slices.Contains(g.Perms, "*") || slices.Contains(g.Perms, perm)
}

// Principal, isteği yapan yönetici ya da servistir.
type Principal struct {
	ID      string  `json:"id"`
	Email   string  `json:"email"`
	Name    string  `json:"name"`
	Session string  `json:"-"`
	Service string  `json:"-"`
	Grants  []Grant `json:"grants"`
}

func (p *Principal) Can(perm string) bool {
	return slices.ContainsFunc(p.Grants, func(g Grant) bool { return g.has(perm) })
}

// Scopes, yetkinin geçerli olduğu kapsamları döndürür. all=true ise kısıt yoktur.
func (p *Principal) Scopes(perm string) (all bool, sites, groups []string) {
	sites, groups = []string{}, []string{}
	for _, g := range p.Grants {
		if !g.has(perm) {
			continue
		}
		switch g.Scope {
		case ScopeGlobal:
			return true, nil, nil
		case ScopeSite:
			sites = append(sites, g.ID)
		case ScopeGroup:
			groups = append(groups, g.ID)
		}
	}
	return false, sites, groups
}

// Allows, yetkinin verilen site/gruplardaki bir kaynağı kapsayıp kapsamadığını söyler.
func (p *Principal) Allows(perm, siteID string, groupIDs []string) bool {
	all, sites, groups := p.Scopes(perm)
	if all || (siteID != "" && slices.Contains(sites, siteID)) {
		return true
	}
	return slices.ContainsFunc(groupIDs, func(g string) bool { return slices.Contains(groups, g) })
}

// Claims, yönetici erişim token'ının içeriğidir.
type Claims struct {
	Email   string  `json:"email"`
	Name    string  `json:"name"`
	Session string  `json:"sid"`
	Grants  []Grant `json:"grants"`
	jwt.RegisteredClaims
}

const TokenIssuer = "lms-identity"

func KeyID(pub ed25519.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub[:9]) }

// Verifier, erişim token'larını identity servisinin JWKS ucundaki açık anahtarla doğrular.
type Verifier struct {
	URL    string
	Client *http.Client
	// Revoked, oturumun erken kapatılıp kapatılmadığını söyler. Token 10 dakika geçerlidir; hesabı kapatılan
	// kişinin o süreyi beklemeden kesilmesini sağlar.
	Revoked func(ctx context.Context, session string) bool

	mu      sync.Mutex
	keys    map[string]ed25519.PublicKey
	fetched time.Time
}

type jwk struct {
	Kty, Crv, Kid, X string
}

func (v *Verifier) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok && time.Since(v.fetched) < time.Hour {
		return k, nil
	}
	if time.Since(v.fetched) < 5*time.Second && v.keys != nil {
		return nil, errors.New("bilinmeyen anahtar")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", v.URL+"/.well-known/jwks.json", nil)
	resp, err := v.Client.Do(req)
	if err != nil {
		if k, ok := v.keys[kid]; ok { // identity kısa süre erişilemezse bilinen anahtarla devam et
			return k, nil
		}
		return nil, Unavailable("Kimlik servisine ulaşılamıyor")
	}
	defer resp.Body.Close()
	var set struct{ Keys []jwk }
	if resp.StatusCode != 200 {
		return nil, Unavailable("Kimlik servisi anahtarları vermedi")
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, Unavailable("Kimlik servisi anahtarları okunamadı")
	}
	v.keys, v.fetched = map[string]ed25519.PublicKey{}, time.Now()
	for _, k := range set.Keys {
		if b, err := base64.RawURLEncoding.DecodeString(k.X); err == nil && len(b) == ed25519.PublicKeySize {
			v.keys[k.Kid] = b
		}
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("bilinmeyen anahtar")
}

func (v *Verifier) Verify(ctx context.Context, token string) (*Principal, time.Time, error) {
	var c Claims
	_, err := jwt.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.key(ctx, kid)
	}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithIssuer(TokenIssuer), jwt.WithAudience("lms"), jwt.WithExpirationRequired())
	if err != nil {
		var p *Problem
		if errors.As(err, &p) {
			return nil, time.Time{}, p
		}
		return nil, time.Time{}, Unauthorized("Oturum geçersiz ya da süresi dolmuş")
	}
	if c.Session != "" && v.Revoked != nil && v.Revoked(ctx, c.Session) {
		return nil, time.Time{}, Unauthorized("Oturum kapatıldı")
	}
	return &Principal{ID: c.Subject, Email: c.Email, Name: c.Name, Session: c.Session, Grants: c.Grants}, c.ExpiresAt.Time, nil
}

// ---- Servisler arası kısa ömürlü token (5 dk) ----

func ServiceToken(key []byte, from, to string) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: "svc:" + from, Audience: jwt.ClaimStrings{to},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
	}).SignedString(key)
}

func VerifyServiceToken(key []byte, self, token string) (string, error) {
	var c jwt.RegisteredClaims
	_, err := jwt.ParseWithClaims(token, &c, func(*jwt.Token) (any, error) { return key, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience(self), jwt.WithExpirationRequired())
	if err != nil || !strings.HasPrefix(c.Issuer, "svc:") {
		return "", Unauthorized("Servis token'ı geçersiz")
	}
	return strings.TrimPrefix(c.Issuer, "svc:"), nil
}

func Bearer(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return t
}

func checkServiceKey(c Config) ([]byte, error) {
	k := []byte(c["SERVICE_KEY"])
	if len(k) < 32 {
		return nil, fmt.Errorf("SERVICE_KEY en az 32 karakter olmalı")
	}
	return k, nil
}

// ServiceTokenFor, hedef servise 5 dakikalık çağrı token'ı üretir.
func (a *App) ServiceTokenFor(to string) (string, error) {
	return ServiceToken(a.serviceKey, a.Name, to)
}

// InternalCaller, ham işleyicilerde servis token'ını doğrular.
func (a *App) InternalCaller(r *http.Request) (string, error) {
	return VerifyServiceToken(a.serviceKey, a.Name, Bearer(r))
}

// RevokeSessions, verilen oturumların erişim token'larını kalan ömürleri boyunca geçersiz kılar.
func (a *App) RevokeSessions(ctx context.Context, ids []string) error {
	if a.Redis == nil {
		return nil
	}
	_, err := a.Redis.Pipelined(ctx, func(p redis.Pipeliner) error {
		for _, id := range ids {
			p.Set(ctx, "revoked:"+id, 1, 15*time.Minute)
		}
		return nil
	})
	return err
}

// sessionRevoked: Redis erişilemezse token kendi süresiyle (en çok 10 dakika) sınırlı kalır.
func (a *App) sessionRevoked(ctx context.Context, id string) bool {
	n, err := a.Redis.Exists(ctx, "revoked:"+id).Result()
	if err != nil && ctx.Err() == nil {
		a.Log.WarnContext(ctx, "oturum iptal listesi okunamadı", "err", err)
	}
	return n > 0
}
