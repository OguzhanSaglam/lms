package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

type ldapConfig struct {
	URL          string `json:"url"`
	BindDN       string `json:"bind_dn"`
	BindPassword string `json:"bind_password"`
	BaseDN       string `json:"base_dn"`
	Filter       string `json:"filter"`
}

func (l ldapConfig) dial() (*ldap.Conn, error) {
	c, err := ldap.DialURL(l.URL, ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		return nil, err
	}
	c.SetTimeout(30 * time.Second)
	if err := c.Bind(l.BindDN, l.BindPassword); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *svc) syncRoutes() {
	s.Read("GET /api/v1/sync-sources", "identity.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT id,name,type,role_id,is_active,last_sync_at,status,last_error,created_at FROM sync_sources WHERE true").Page()
	})
	s.Write("POST /api/v1/sync-sources", "identity.manage", "identity.sync_source.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name   string     `json:"name"`
			RoleID *string    `json:"role_id"`
			Config ldapConfig `json:"config"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		u, err := url.Parse(in.Config.URL)
		if err != nil || (u.Scheme != "ldaps" && !(u.Scheme == "ldap" && s.Cfg.Bool("LDAP_ALLOW_PLAIN", false))) {
			return nil, p.Invalid("config.url", "ldaps:// adresi olmalı")
		}
		if in.Name == "" || in.Config.BaseDN == "" || in.Config.BindDN == "" {
			return nil, p.Invalid("config", "ad, base_dn ve bind_dn zorunlu")
		}
		if in.Config.Filter == "" {
			in.Config.Filter = "(&(objectClass=user)(objectCategory=person)(mail=*))"
		}
		id := p.NewID()
		b, _ := json.Marshal(in.Config)
		c.Target("sync_source", id, map[string]string{"name": in.Name, "url": in.Config.URL, "base_dn": in.Config.BaseDN})
		c.Status(201)
		_, err = c.Exec("INSERT INTO sync_sources(id,name,type,config_encrypted,role_id) VALUES($1,$2,'ldap',$3,$4)", id, in.Name, s.seal.Seal(b, id), in.RoleID)
		return map[string]string{"id": id}, err
	})
	s.Write("POST /api/v1/sync-sources/{id}/run", "identity.manage", "identity.sync_source.run", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("sync_source", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		n, err := s.syncOne(c, id)
		if err != nil {
			s.Log.ErrorContext(c, "dizin eşitlemesi başarısız", "err", err)
			return nil, p.Unavailable("Dizin sunucusuyla eşitlenemedi")
		}
		return map[string]int{"synced": n}, nil
	})
	s.Every("ldap-sync", s.Cfg.Dur("LDAP_SYNC_INTERVAL", 15*time.Minute), func(ctx context.Context) error {
		src, err := p.IntoAll[struct{ ID string }](ctx, s.DB, "SELECT id FROM sync_sources WHERE is_active")
		if err != nil {
			return err
		}
		for _, x := range src {
			if _, err := s.syncOne(ctx, x.ID); err != nil {
				s.Log.ErrorContext(ctx, "dizin eşitlemesi başarısız", "source", x.ID, "err", err)
			}
		}
		return nil
	})
}

func (s *svc) loadLDAP(ctx context.Context, id string) (ldapConfig, *string, error) {
	var enc []byte
	var role *string
	var l ldapConfig
	if err := s.DB.QueryRow(ctx, "SELECT config_encrypted, role_id FROM sync_sources WHERE id=$1", id).Scan(&enc, &role); err != nil {
		return l, nil, err
	}
	b, err := s.seal.Open(enc, id)
	if err != nil {
		return l, nil, err
	}
	return l, role, json.Unmarshal(b, &l)
}

// syncOne, dizindeki kullanıcıları ekler/günceller, dizinden kalkanları kapatır.
func (s *svc) syncOne(ctx context.Context, id string) (n int, err error) {
	defer func() {
		st, msg := "ok", ""
		if err != nil {
			st, msg = "error", err.Error()
		}
		_, _ = s.DB.Exec(context.WithoutCancel(ctx), "UPDATE sync_sources SET last_sync_at=now(), status=$2, last_error=$3 WHERE id=$1", id, st, msg)
	}()
	l, role, err := s.loadLDAP(ctx, id)
	if err != nil {
		return 0, err
	}
	conn, err := l.dial()
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	res, err := conn.SearchWithPaging(ldap.NewSearchRequest(l.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, l.Filter,
		[]string{"mail", "displayName", "cn", "userAccountControl"}, nil), 500)
	if err != nil {
		return 0, err
	}
	if len(res.Entries) == 0 { // boş sonuç tüm hesapları kapatmasın
		return 0, fmt.Errorf("dizin sorgusu hiç kullanıcı döndürmedi")
	}
	seen := make([]string, 0, len(res.Entries))
	err = s.Tx(ctx, func(tx pgx.Tx) error {
		for _, e := range res.Entries {
			mail, name := strings.ToLower(e.GetAttributeValue("mail")), e.GetAttributeValue("displayName")
			if mail == "" {
				continue
			}
			if name == "" {
				name = e.GetAttributeValue("cn")
			}
			var uac int
			_, _ = fmt.Sscan(e.GetAttributeValue("userAccountControl"), &uac)
			st := "active"
			if uac&2 != 0 { // ACCOUNTDISABLE
				st = "disabled"
			}
			ext := id + "|" + e.DN
			seen = append(seen, ext)
			var uid string
			var created, changed bool
			if err := tx.QueryRow(ctx, `INSERT INTO users(id,email,display_name,source,external_id,status) VALUES($1,$2,$3,'ad',$4,$5)
				ON CONFLICT (source,external_id) WHERE external_id IS NOT NULL AND deleted_at IS NULL DO UPDATE SET email=excluded.email, display_name=excluded.display_name, status=excluded.status, updated_at=now()
				RETURNING id, xmax=0, true`, p.NewID(), mail, name, ext, st).Scan(&uid, &created, &changed); err != nil {
				return fmt.Errorf("%s: %w", mail, err)
			}
			if created && role != nil {
				if _, err := tx.Exec(ctx, "INSERT INTO user_roles VALUES($1,$2,'global',NULL) ON CONFLICT DO NOTHING", uid, *role); err != nil {
					return err
				}
			}
			if st == "disabled" {
				if err := s.closeSessions(ctx, tx, "user_id=$1", uid); err != nil {
					return err
				}
			}
			topic := p.TopicUserUpdated
			if created {
				topic = p.TopicUserCreated
			}
			if err := s.emitUser(ctx, tx, topic, uid); err != nil {
				return err
			}
			n++
		}
		gone, err := p.IntoAll[struct{ ID string }](ctx, tx, "UPDATE users SET status='disabled', updated_at=now() WHERE source='ad' AND external_id LIKE $1 AND NOT external_id = ANY($2) AND status='active' RETURNING id", id+"|%", seen)
		if err != nil {
			return err
		}
		for _, g := range gone {
			if err := s.closeSessions(ctx, tx, "user_id=$1", g.ID); err != nil {
				return err
			}
			if err := s.emitUser(ctx, tx, p.TopicUserUpdated, g.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// ldapLogin, AD kullanıcısının parolasını dizine bağlanarak doğrular; parola saklanmaz.
func (s *svc) ldapLogin(ctx context.Context, ext, pw string) bool {
	src, dn, ok := strings.Cut(ext, "|")
	if !ok || pw == "" { // boş parola LDAP'ta anonim bağlanır
		return false
	}
	l, _, err := s.loadLDAP(ctx, src)
	if err != nil {
		return false
	}
	c, err := ldap.DialURL(l.URL, ldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}))
	if err != nil {
		s.Log.ErrorContext(ctx, "dizine ulaşılamadı", "err", err)
		return false
	}
	defer c.Close()
	return c.Bind(dn, pw) == nil
}
