// Package pam: kasalar, onaylı erişim oturumları, parola rotasyonu (LAPS) ve uzak oturum politikası.
package pam

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"golang.org/x/crypto/nacl/box"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "pam", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	kms  KMS
	seal *p.Sealer
}

const secCols = "s.id,s.name,s.type,s.username,s.vault_id,v.name AS vault_name,s.device_id,s.version,s.rotation_days,s.last_rotated_at,s.created_at"
const sesSQL = "SELECT x.*, coalesce(s.name, 'Uzak oturum: '||d.hostname) AS secret_name, d.site_id, d.group_ids FROM pam_sessions x LEFT JOIN secrets s ON s.id=x.secret_id LEFT JOIN device_refs d ON d.device_id=coalesce(x.device_id,s.device_id) WHERE true"

func initService(ctx context.Context, a *p.App) error {
	if err := a.Cfg.Need("PAM_MASTER_KEYS"); err != nil {
		return err
	}
	s := &svc{App: a}
	var err error
	if s.kms, err = newLocalKMS(a.Cfg["PAM_MASTER_KEYS"]); err != nil {
		return err
	}
	if s.seal, err = a.Sealer("pam-rotation"); err != nil {
		return err
	}
	fresh, err := a.Empty(ctx, "vaults")
	if err != nil {
		return err
	}
	for _, v := range []string{"Sunucular", "Ağ cihazları", "Servis hesapları", "Yerel yöneticiler"} {
		if !fresh {
			break
		}
		if _, err := a.DB.Exec(ctx, "INSERT INTO vaults(id,name) VALUES($1,$2) ON CONFLICT DO NOTHING", p.NewID(), a.Cfg.Tr(v)); err != nil {
			return err
		}
	}
	a.TrackDevices(nil)
	a.OnTaskUpdate(s.onTask)
	s.routes()
	a.Every("expiry", a.Cfg.Dur("PAM_TICK", 30*time.Second), s.expire)
	a.Every("rotation", 10*time.Minute, func(ctx context.Context) error {
		ids, err := p.IntoAll[struct{ ID string }](ctx, a.DB, "SELECT id FROM secrets s WHERE deleted_at IS NULL AND device_id IS NOT NULL AND rotation_days IS NOT NULL AND last_rotated_at<now()-make_interval(days=>rotation_days) AND NOT EXISTS (SELECT 1 FROM rotation_jobs WHERE secret_id=s.id AND (state='pending' OR scheduled_at>now()-interval '6 hours'))")
		for _, x := range ids {
			if err == nil {
				err = a.Tx(ctx, func(tx pgx.Tx) error { return s.rotate(ctx, tx, x.ID) })
			}
		}
		return err
	})
	a.Every("rewrap", time.Hour, s.rewrap)
	return nil
}

func (s *svc) routes() {
	s.Read("GET /api/v1/pam/vaults", "pam.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM vaults WHERE true").Page() })
	s.Write("POST /api/v1/pam/vaults", "pam.manage", "pam.vault.create", func(c *p.Ctx) (any, error) {
		var in struct{ Name string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("vault", id, in)
		c.Status(201)
		return c.One("INSERT INTO vaults(id,name,owner_id) VALUES($1,$2,$3) RETURNING *", id, in.Name, c.P.ID)
	})
	s.Read("GET /api/v1/pam/secrets", "pam.read", func(c *p.Ctx) (any, error) { // yalnızca üst veri; değer hiçbir listede yer almaz
		return c.Query("SELECT "+secCols+" FROM secrets s JOIN vaults v ON v.id=s.vault_id LEFT JOIN device_refs d ON d.device_id=s.device_id WHERE s.deleted_at IS NULL").Eq("vault_id", "s.vault_id").Search("search", "s.name", "s.username").Scope("d.site_id", "d.group_ids").Page()
	})
	s.Write("POST /api/v1/pam/secrets", "pam.manage", "pam.secret.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Vault    string  `json:"vault_id"`
			Name     string  `json:"name"`
			Type     string  `json:"type"`
			Username string  `json:"username"`
			Value    string  `json:"value"`
			Device   *string `json:"device_id"`
			Days     *int    `json:"rotation_days"`
		}{Type: "password"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Name == "" || in.Value == "" || !p.IsUUID(in.Vault) {
			return nil, p.Invalid("value", "kasa, ad ve gizli değer zorunlu")
		}
		if in.Device != nil {
			if _, err := c.Device(*in.Device); err != nil {
				return nil, err
			}
		} else if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("secret", id, map[string]any{"name": in.Name, "username": in.Username, "device_id": in.Device})
		e, err := encrypt(s.kms, in.Value, id)
		if err != nil {
			return nil, err
		}
		if _, err := c.Exec("INSERT INTO secrets(id,vault_id,name,type,username,device_id,ciphertext,dek_wrapped,kek_id,rotation_days) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", id, in.Vault, in.Name, in.Type, in.Username, in.Device, e.Cipher, e.DEK, e.KEK, in.Days); err != nil {
			return nil, err
		}
		c.Status(201)
		return c.One("SELECT "+secCols+" FROM secrets s JOIN vaults v ON v.id=s.vault_id WHERE s.id=$1", id)
	})
	secret := func(c *p.Ctx) (id, dev string, err error) {
		if id, err = c.ID("id"); err != nil {
			return
		}
		c.Target("secret", id, nil)
		if err = c.DB().QueryRow(c, "SELECT coalesce(device_id::text,'') FROM secrets WHERE id=$1 AND deleted_at IS NULL", id).Scan(&dev); err != nil {
			return
		}
		if dev == "" {
			err = c.RequireGlobal()
		} else {
			_, err = c.Device(dev)
		}
		return
	}
	s.Write("POST /api/v1/pam/secrets/{id}/rotate", "pam.manage", "pam.secret.rotate", func(c *p.Ctx) (any, error) {
		id, dev, err := secret(c)
		if err != nil {
			return nil, err
		}
		if dev == "" {
			return nil, p.Conflict("Otomatik değişim yalnızca bir cihaza bağlı hesaplarda çalışır")
		}
		c.Status(202)
		return map[string]string{"state": "pending"}, s.rotate(c, c.DB(), id)
	})
	s.Write("DELETE /api/v1/pam/secrets/{id}", "pam.manage", "pam.secret.delete", func(c *p.Ctx) (any, error) {
		id, _, err := secret(c)
		if err != nil {
			return nil, err
		}
		return c.One("UPDATE secrets SET deleted_at=now(), name=name||' (silindi '||id||')' WHERE id=$1 RETURNING id", id)
	})

	s.Read("GET /api/v1/pam/sessions", "pam.read", func(c *p.Ctx) (any, error) {
		q := c.Query("SELECT * FROM ("+sesSQL+") x WHERE true").Eq("state", "x.state")
		if all, sites, groups := c.P.Scopes(c.Perm); !all {
			q.And("(x.requester_id=" + q.Arg(c.P.ID) + " OR x.site_id=ANY(" + q.Arg(sites) + "::uuid[]) OR x.group_ids && " + q.Arg(groups) + "::uuid[])")
		}
		return q.Page()
	})
	s.Write("POST /api/v1/pam/sessions", "pam.session.request", "pam.session.request", func(c *p.Ctx) (any, error) {
		in := struct {
			Kind    string  `json:"kind"`
			Secret  *string `json:"secret_id"`
			Device  *string `json:"device_id"`
			Reason  string  `json:"reason"`
			Minutes int     `json:"duration_minutes"`
		}{Kind: "secret", Minutes: 60}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if len(strings.TrimSpace(in.Reason)) < 5 {
			return nil, p.Invalid("reason", "neden gerektiğini yazın")
		}
		if in.Kind == "remote" {
			in.Secret = nil
			if in.Device == nil {
				return nil, p.Invalid("device_id", "cihaz seçin")
			}
		} else {
			if in.Secret == nil {
				return nil, p.Invalid("secret_id", "hesap seçin")
			}
			in.Device = nil
			if err := c.DB().QueryRow(c, "SELECT device_id::text FROM secrets WHERE id=$1 AND deleted_at IS NULL", *in.Secret).Scan(&in.Device); err != nil {
				return nil, err
			}
		}
		if in.Device != nil {
			if _, err := c.Device(*in.Device); err != nil {
				return nil, err
			}
		} else if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("pam_session", id, in)
		if _, err := c.Exec("INSERT INTO pam_sessions(id,kind,requester_id,requester_email,secret_id,device_id,reason,duration_minutes) VALUES($1,$2,$3,$4,$5,$6,$7,$8)", id, in.Kind, c.P.ID, c.P.Email, in.Secret, in.Device, in.Reason, in.Minutes); err != nil {
			return nil, err
		}
		c.Status(201)
		return s.emit(c, id)
	})
	s.Write("POST /api/v1/pam/sessions/{id}/{decision}", "", "pam.session.decide", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		act := c.R.PathValue("decision")
		c.Target("pam_session", id, map[string]string{"decision": act})
		var x struct {
			Requester string   `json:"requester_id"`
			Secret    string   `json:"secret_id"`
			Device    string   `json:"device_id"`
			State     string   `json:"state"`
			Site      string   `json:"site_id"`
			Groups    []string `json:"group_ids"`
		}
		var b []byte
		if err := c.DB().QueryRow(c, "SELECT to_jsonb(q) FROM ("+sesSQL+") q WHERE q.id=$1", id).Scan(&b); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &x); err != nil {
			return nil, err
		}
		switch act {
		case "approve", "deny":
			if !c.P.Allows("pam.session.approve", x.Site, x.Groups) {
				return nil, p.Forbidden("Onay yetkiniz yok")
			}
			if x.Requester == c.P.ID {
				return nil, p.Forbidden("Kendi isteğinizi onaylayamazsınız")
			}
			st := map[string]string{"approve": "approved", "deny": "denied"}[act]
			n, err := c.Exec("UPDATE pam_sessions SET state=$2, approver_id=$3, approver_email=$4, decided_at=now(), expires_at=CASE WHEN $2='approved' THEN now()+make_interval(mins=>duration_minutes) END WHERE id=$1 AND state='requested'", id, st, c.P.ID, c.P.Email)
			if err != nil {
				return nil, err
			}
			if n == 0 {
				return nil, p.Conflict("İstek zaten sonuçlanmış")
			}
		case "reveal":
			if x.Requester != c.P.ID {
				return nil, p.Forbidden("Bu erişim size verilmedi")
			}
			if x.Secret == "" {
				return nil, p.Conflict("Uzak oturum izni parola içermez")
			}
			n, err := c.Exec("UPDATE pam_sessions SET state='active', started_at=coalesce(started_at,now()), reveal_count=reveal_count+1 WHERE id=$1 AND state IN ('approved','active') AND expires_at>now()", id)
			if err != nil {
				return nil, err
			}
			if n == 0 {
				return nil, p.Forbidden("Onaylı ve süresi geçerli bir erişim yok")
			}
			var e envelope
			var user string
			if err := c.DB().QueryRow(c, "SELECT ciphertext,dek_wrapped,kek_id,username FROM secrets WHERE id=$1", x.Secret).Scan(&e.Cipher, &e.DEK, &e.KEK, &user); err != nil {
				return nil, err
			}
			v, err := decrypt(s.kms, e, x.Secret)
			if err != nil {
				return nil, err
			}
			// Parola yanıtı idempotency tablosuna düz metin yazılmaz: doğrudan ve yalnızca commit sonrası gönderilir.
			c.W.Header().Set("Cache-Control", "no-store")
			w := c.Raw()
			c.After(func() {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"username": user, "value": v})
			})
			return map[string]string{"state": "active"}, nil
		case "end":
			if x.Requester != c.P.ID && !c.P.Allows("pam.session.approve", x.Site, x.Groups) {
				return nil, p.Forbidden("Bu erişimi bitiremezsiniz")
			}
			if err := s.end(c, c.DB(), id, "ended"); err != nil {
				return nil, err
			}
		default:
			return nil, p.NotFound("İşlem")
		}
		return s.emit(c, id)
	})

	// remote-service her oturumdan önce bu kararı alır.
	s.Internal("POST /internal/v1/remote-decision", func(c *p.Ctx) (any, error) {
		var in struct {
			Admin      string `json:"admin_id"`
			Device     string `json:"device_id"`
			Unattended bool   `json:"unattended"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		var max int
		var rec bool
		if err := c.DB().QueryRow(c, "SELECT max_minutes,record FROM remote_policy").Scan(&max, &rec); err != nil {
			return nil, err
		}
		if in.Unattended { // sessiz mod yalnızca bu cihaz için onaylanmış PAM oturumuyla
			var left float64
			if err := c.DB().QueryRow(c, "UPDATE pam_sessions SET state='active', started_at=coalesce(started_at,now()) WHERE id=(SELECT id FROM pam_sessions WHERE kind='remote' AND requester_id=$1 AND device_id=$2 AND state IN ('approved','active') AND expires_at>now() ORDER BY id DESC LIMIT 1) RETURNING extract(epoch FROM expires_at-now())/60", in.Admin, in.Device).Scan(&left); err != nil {
				return nil, p.Forbidden("Kullanıcı onayı olmadan bağlanmak için onaylı PAM isteği gerekli")
			}
			max = min(max, int(left)+1)
		}
		return map[string]any{"max_minutes": max, "record": rec, "consent": !in.Unattended}, nil
	})
	s.Read("GET /api/v1/pam/remote-policy", "pam.read", func(c *p.Ctx) (any, error) { return c.One("SELECT max_minutes,record,updated_at FROM remote_policy") })
	s.Write("PUT /api/v1/pam/remote-policy", "pam.manage", "pam.remote_policy.update", func(c *p.Ctx) (any, error) {
		var in struct {
			Max    int  `json:"max_minutes"`
			Record bool `json:"record"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Max < 5 || in.Max > 480 {
			return nil, p.Invalid("max_minutes", "5 ile 480 arasında olmalı")
		}
		c.Target("remote_policy", "", in)
		return c.One("UPDATE remote_policy SET max_minutes=$1, record=$2, updated_at=now() RETURNING max_minutes,record,updated_at", in.Max, in.Record)
	})
}

func (s *svc) emit(c *p.Ctx, id string) (json.RawMessage, error) {
	var b []byte
	if err := c.DB().QueryRow(c, "SELECT to_jsonb(q) FROM ("+sesSQL+") q WHERE q.id=$1", id).Scan(&b); err != nil {
		return nil, err
	}
	return b, c.Emit(p.TopicPAMSession, id, json.RawMessage(b))
}

// end, oturumu kapatır; parola gösterildiyse hemen değiştirilmesini ister.
func (s *svc) end(ctx context.Context, q p.Querier, id, state string) error {
	var secret, device *string
	var reveals int
	if err := q.QueryRow(ctx, "UPDATE pam_sessions x SET state=$2, ended_at=now() WHERE id=$1 AND state IN ('requested','approved','active') RETURNING secret_id::text,(SELECT device_id::text FROM secrets WHERE id=x.secret_id),reveal_count", id, state).Scan(&secret, &device, &reveals); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return p.Conflict("Erişim zaten bitmiş")
		}
		return err
	}
	if reveals > 0 && secret != nil && device != nil {
		return s.rotate(ctx, q, *secret)
	}
	return nil
}

func (s *svc) expire(ctx context.Context) error {
	ids, err := p.IntoAll[struct{ ID string }](ctx, s.DB, "SELECT id FROM pam_sessions WHERE (state IN ('approved','active') AND expires_at<now()) OR (state='requested' AND created_at<now()-interval '24 hours')")
	for _, x := range ids {
		if err == nil {
			err = s.Tx(ctx, func(tx pgx.Tx) error {
				if err := s.end(ctx, tx, x.ID, "expired"); err != nil {
					return err
				}
				return p.Emit(ctx, tx, p.TopicPAMSession, x.ID, map[string]string{"id": x.ID, "state": "expired"})
			})
		}
	}
	return err
}

// rotate, cihazdan yeni parola üretmesini ister (LAPS). Agent parolayı tek kullanımlık açık anahtarla
// mühürler; görev kuyruğunda ve olay hattında hiçbir zaman düz metin bulunmaz.
func (s *svc) rotate(ctx context.Context, q p.Querier, secret string) error {
	var dev, user string
	if err := q.QueryRow(ctx, "SELECT device_id,username FROM secrets WHERE id=$1 AND device_id IS NOT NULL AND deleted_at IS NULL", secret).Scan(&dev, &user); err != nil {
		return err
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	job := p.NewID()
	n, err := q.Exec(ctx, "INSERT INTO rotation_jobs(id,secret_id,private_key_sealed) VALUES($1,$2,$3) ON CONFLICT (secret_id) WHERE state='pending' DO NOTHING", job, secret, s.seal.Seal(priv[:], job))
	if err != nil || n.RowsAffected() == 0 {
		return err
	}
	dl := time.Now().Add(7 * 24 * time.Hour)
	_, err = s.RequestTask(ctx, q, p.TaskRequest{DeviceID: dev, Type: "pam.rotate_local_admin", SourceRef: job, Deadline: &dl, Urgent: true, Payload: map[string]string{"username": user, "public_key": base64.StdEncoding.EncodeToString(pub[:])}})
	return err
}

func (s *svc) onTask(ctx context.Context, q p.Querier, u p.TaskUpdate) error {
	if !u.Terminal() {
		return nil
	}
	if u.State != "done" {
		_, err := q.Exec(ctx, "UPDATE rotation_jobs SET state='failed', last_error=$2, private_key_sealed=NULL, finished_at=now() WHERE id=$1 AND state='pending'", u.SourceRef, u.Error)
		return err
	}
	var secret string
	var enc []byte
	if err := q.QueryRow(ctx, "SELECT secret_id,private_key_sealed FROM rotation_jobs WHERE id=$1 AND state='pending' FOR UPDATE", u.SourceRef).Scan(&secret, &enc); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	var res struct {
		Sealed []byte `json:"sealed_password"`
	}
	if err := json.Unmarshal(u.Result, &res); err != nil {
		return err
	}
	pb, err := s.seal.Open(enc, u.SourceRef)
	if err != nil || len(pb) != 32 {
		return errors.New("rotasyon anahtarı açılamadı")
	}
	priv := [32]byte(pb)
	pub, err := derivePublic(&priv)
	if err != nil {
		return err
	}
	pw, ok := box.OpenAnonymous(nil, res.Sealed, pub, &priv)
	if !ok || len(pw) < 12 {
		return errors.New("cihazın gönderdiği parola açılamadı")
	}
	e, err := encrypt(s.kms, string(pw), secret)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "INSERT INTO secret_versions(secret_id,version,ciphertext,dek_wrapped,kek_id) SELECT id,version,ciphertext,dek_wrapped,kek_id FROM secrets WHERE id=$1", secret); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "UPDATE secrets SET ciphertext=$2, dek_wrapped=$3, kek_id=$4, version=version+1, last_rotated_at=now() WHERE id=$1", secret, e.Cipher, e.DEK, e.KEK); err != nil {
		return err
	}
	_, err = q.Exec(ctx, "UPDATE rotation_jobs SET state='done', private_key_sealed=NULL, finished_at=now() WHERE id=$1", u.SourceRef)
	return err
}

// rewrap, etkin olmayan KEK ile sarılı DEK'leri yeni KEK ile yeniden sarar; içerik yeniden şifrelenmez.
func (s *svc) rewrap(ctx context.Context) error {
	for {
		n := 0
		err := s.Tx(ctx, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT id::text,dek_wrapped,kek_id FROM secrets WHERE kek_id<>$1 LIMIT 100 FOR UPDATE SKIP LOCKED", s.kms.Active())
			if err != nil {
				return err
			}
			type r struct {
				id, kek string
				w       []byte
			}
			var rs []r
			for rows.Next() {
				var x r
				if err := rows.Scan(&x.id, &x.w, &x.kek); err != nil {
					rows.Close()
					return err
				}
				rs = append(rs, x)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			for _, x := range rs {
				dek, err := s.kms.Unwrap(x.w, x.kek, x.id)
				if err != nil {
					return err
				}
				w, id, err := s.kms.Wrap(dek, x.id)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE secrets SET dek_wrapped=$2, kek_id=$3 WHERE id=$1", x.id, w, id); err != nil {
					return err
				}
				n++
			}
			return nil
		})
		if err != nil || n == 0 {
			return err
		}
	}
}
