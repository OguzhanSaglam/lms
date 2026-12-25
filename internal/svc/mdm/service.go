// Package mdm: mobil cihaz kaydı, profil/uygulama dağıtımı ve uzaktan komutlar.
//
// Cihaz tarafı, LMS mobil istemcisinin kullandığı JSON check-in protokolüdür. Apple Business Manager
// ve Android Enterprise köprüsü üretici sertifikası gerektirir; bkz. docs/11-UYGULAMA-DURUMU.md.
package mdm

import (
	"context"
	"embed"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "mdm", Migrations: migrations, Init: initService}

const devSQL = "SELECT id,name,platform,os_version,model,serial_number,user_email,site_id,status,compromised,compliant,last_seen_at,created_at FROM mobile_devices WHERE true"

func initService(_ context.Context, a *p.App) error {
	seal, err := a.Sealer("mdm")
	if err != nil {
		return err
	}
	a.Read("GET /api/v1/mdm/devices", "mdm.read", func(c *p.Ctx) (any, error) {
		return c.Query(devSQL).Eq("status", "status").Eq("platform", "platform").Search("search", "name", "user_email", "serial_number").Scope("site_id", "").Page()
	})
	a.Write("POST /api/v1/mdm/devices", "mdm.manage", "mdm.device.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name     string `json:"name"`
			Platform string `json:"platform"`
			Email    string `json:"user_email"`
			Site     string `json:"site_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Name == "" || !p.IsUUID(in.Site) {
			return nil, p.Invalid("site_id", "ad ve şube zorunlu")
		}
		if err := c.RequireScope(in.Site, nil); err != nil {
			return nil, err
		}
		id, tok := p.NewID(), p.RandomToken(24)
		c.Target("mobile_device", id, in)
		if _, err := c.Exec("INSERT INTO mobile_devices(id,name,platform,user_email,site_id,enroll_hash,enroll_expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '24 hours')", id, in.Name, in.Platform, in.Email, in.Site, p.HashToken(tok)); err != nil {
			return nil, err
		}
		c.Status(201)
		return map[string]any{"id": id, "name": in.Name, "status": "pending", "enrollment_token": tok, "enrollment_url": a.Cfg.Str("PUBLIC_URL", "https://lms.kurum.local") + "/api/v1/mdm/checkin"}, nil
	})
	a.Read("GET /api/v1/mdm/profiles", "mdm.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT id,name,type,platform,version,created_at FROM mobile_profiles WHERE true").Page()
	})
	a.Write("POST /api/v1/mdm/profiles", "mdm.manage", "mdm.profile.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string          `json:"name"`
			Type     string          `json:"type"`
			Platform string          `json:"platform"`
			Payload  json.RawMessage `json:"payload"`
		}{Platform: "all"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Name == "" || len(in.Payload) == 0 {
			return nil, p.Invalid("payload", "ad ve ayarlar zorunlu")
		}
		id := p.NewID()
		c.Target("mobile_profile", id, map[string]string{"name": in.Name, "type": in.Type}) // Wi-Fi parolası gibi değerler denetime yazılmaz
		c.Status(201)
		return c.One("INSERT INTO mobile_profiles(id,name,type,platform,payload_encrypted) VALUES($1,$2,$3,$4,$5) RETURNING id,name,type,platform,version", id, in.Name, in.Type, in.Platform, seal.Seal(in.Payload, id))
	})
	a.Read("GET /api/v1/mdm/apps", "mdm.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM mobile_apps WHERE true").Page() })
	a.Write("POST /api/v1/mdm/apps", "mdm.manage", "mdm.app.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name     string `json:"name"`
			Platform string `json:"platform"`
			Store    string `json:"store_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("mobile_app", id, in)
		c.Status(201)
		return c.One("INSERT INTO mobile_apps(id,name,platform,store_id) VALUES($1,$2,$3,$4) RETURNING *", id, in.Name, in.Platform, in.Store)
	})
	a.Read("GET /api/v1/mdm/commands", "mdm.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT x.id,x.device_id,d.name AS device_name,x.type,x.ref_id,x.state,x.result,x.initiated_by,x.created_at,x.updated_at FROM mobile_commands x JOIN mobile_devices d ON d.id=x.device_id WHERE true").Eq("device_id", "x.device_id").Eq("state", "x.state").Scope("d.site_id", "").Page()
	})
	a.Write("POST /api/v1/mdm/commands", "mdm.manage", "mdm.command.send", func(c *p.Ctx) (any, error) {
		var in struct {
			Device string  `json:"device_id"`
			Type   string  `json:"type"`
			Ref    *string `json:"ref_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("mobile_device", in.Device, in)
		var site, st string
		if err := c.DB().QueryRow(c, "SELECT site_id,status FROM mobile_devices WHERE id=$1", in.Device).Scan(&site, &st); err != nil {
			return nil, err
		}
		if err := c.RequireScope(site, nil); err != nil {
			return nil, err
		}
		if st != "enrolled" {
			return nil, p.Conflict("Cihaz kayıtlı değil")
		}
		if (in.Type == "install_profile" || in.Type == "install_app") && in.Ref == nil {
			return nil, p.Invalid("ref_id", "profil ya da uygulama seçin")
		}
		c.Status(202)
		return c.One("INSERT INTO mobile_commands(id,device_id,type,ref_id,initiated_by) VALUES($1,$2,$3,$4,$5) RETURNING *", p.NewID(), in.Device, in.Type, in.Ref, c.P.Email)
	})

	// Check-in: ilk çağrı kayıt anahtarıyla cihaz anahtarını alır; sonrakiler durum bildirip komut çeker.
	a.Public("POST /api/v1/mdm/checkin", func(c *p.Ctx) (any, error) {
		if !a.Limit(c, "mdm:"+p.ClientIP(c.R), 120) {
			return nil, p.TooMany()
		}
		var in struct {
			Enroll      string `json:"enrollment_token"`
			OS          string `json:"os_version"`
			Model       string `json:"model"`
			Serial      string `json:"serial_number"`
			Push        string `json:"push_token"`
			Compromised bool   `json:"compromised"`
			Results     []struct {
				ID     string          `json:"id"`
				State  string          `json:"state"`
				Result json.RawMessage `json:"result"`
			} `json:"results"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		out := map[string]any{}
		var id string
		var err error
		if in.Enroll != "" {
			tok := p.RandomToken(32)
			if err = c.DB().QueryRow(c, "UPDATE mobile_devices SET status='enrolled', token_hash=$2, enroll_hash=NULL WHERE enroll_hash=$1 AND enroll_expires_at>now() RETURNING id", p.HashToken(in.Enroll), p.HashToken(tok)).Scan(&id); err != nil {
				return nil, p.Unauthorized("Kayıt anahtarı geçersiz ya da süresi dolmuş")
			}
			out["device_token"] = tok
		} else if err = c.DB().QueryRow(c, "SELECT id FROM mobile_devices WHERE token_hash=$1 AND status='enrolled' FOR UPDATE", p.HashToken(p.Bearer(c.R))).Scan(&id); err != nil {
			return nil, p.Unauthorized("Cihaz anahtarı geçersiz")
		}
		if _, err := c.Exec("UPDATE mobile_devices SET os_version=coalesce(nullif($2,''),os_version), model=coalesce(nullif($3,''),model), serial_number=coalesce(nullif($4,''),serial_number), push_token=coalesce(nullif($5,''),push_token), compromised=$6, compliant=NOT $6, last_seen_at=now() WHERE id=$1", id, in.OS, in.Model, in.Serial, in.Push, in.Compromised); err != nil {
			return nil, err
		}
		for _, r := range in.Results {
			if !p.IsUUID(r.ID) || (r.State != "done" && r.State != "failed") {
				continue
			}
			var res *string
			if len(r.Result) > 0 {
				x := string(r.Result)
				res = &x
			}
			var typ string
			if err := c.DB().QueryRow(c, "UPDATE mobile_commands SET state=$3, result=$4::jsonb, updated_at=now() WHERE id=$1 AND device_id=$2 AND state='sent' RETURNING type", r.ID, id, r.State, res).Scan(&typ); err == pgx.ErrNoRows {
				continue
			} else if err != nil {
				return nil, err
			}
			if typ == "wipe" && r.State == "done" {
				if _, err := c.Exec("UPDATE mobile_devices SET status='wiped', token_hash=NULL WHERE id=$1", id); err != nil {
					return nil, err
				}
			}
		}
		rows, err := p.IntoAll[struct {
			ID   string  `json:"id"`
			Type string  `json:"type"`
			Ref  *string `json:"ref_id"`
		}](c, c.DB(), "UPDATE mobile_commands SET state='sent', updated_at=now() WHERE device_id=$1 AND state IN ('queued','sent') RETURNING id,type,ref_id", id)
		if err != nil {
			return nil, err
		}
		cmds := []any{}
		for _, r := range rows {
			m := map[string]any{"id": r.ID, "type": r.Type}
			switch {
			case r.Type == "install_profile" && r.Ref != nil:
				var enc []byte
				var typ string
				if err := c.DB().QueryRow(c, "SELECT payload_encrypted,type FROM mobile_profiles WHERE id=$1", *r.Ref).Scan(&enc, &typ); err != nil {
					return nil, err
				}
				b, err := seal.Open(enc, *r.Ref)
				if err != nil {
					return nil, err
				}
				m["profile_type"], m["payload"] = typ, json.RawMessage(b)
			case r.Type == "install_app" && r.Ref != nil:
				b, err := c.One("SELECT name,platform,store_id FROM mobile_apps WHERE id=$1", *r.Ref)
				if err != nil {
					return nil, err
				}
				m["app"] = b
			}
			cmds = append(cmds, m)
		}
		out["commands"], out["next_checkin_sec"] = cmds, 900
		return out, c.Emit(p.TopicMDMUpdated, id, map[string]any{"device_id": id, "compromised": in.Compromised, "at": time.Now().UTC()})
	})
	return nil
}
