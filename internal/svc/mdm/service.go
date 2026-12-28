// Package mdm: mobil cihaz kaydı, profil/uygulama dağıtımı ve uzaktan komutlar.
//
// Üç bağlantı yolu vardır: iPhone/iPad için Apple MDM protokolü (apple.go), Android için Google'ın Android Management
// API'si (android.go) ve bunların kurulmadığı ortamlar için basit JSON check-in protokolü (aşağıda).
package mdm

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"github.com/skip2/go-qrcode"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "mdm", Migrations: migrations, Init: initService}

const devSQL = "SELECT id,name,platform,connector,ownership,os_version,model,serial_number,user_email,site_id,status,compromised,compliant,push_error,cert_expires_at,details,last_seen_at,created_at FROM mobile_devices WHERE true"

type svc struct {
	*p.App
	seal    *p.Sealer
	apple   appleState
	android androidState
}

func initService(_ context.Context, a *p.App) error {
	seal, err := a.Sealer("mdm")
	if err != nil {
		return err
	}
	s := &svc{App: a, seal: seal}
	s.appleRoutes()
	s.androidRoutes()
	tick := a.Cfg.Dur("MDM_TICK", 3*time.Second)
	a.Every("mdm-push", tick, s.push)
	a.Every("mdm-renew", time.Hour, s.renewals)
	a.Every("mdm-android-commands", tick, s.androidCommands)
	a.Every("mdm-android-sync", a.Cfg.Dur("MDM_ANDROID_SYNC", time.Minute), s.androidSync)
	a.Read("GET /api/v1/mdm/devices", "mdm.read", func(c *p.Ctx) (any, error) {
		return c.Query(devSQL).Eq("status", "status").Eq("platform", "platform").Search("search", "name", "user_email", "serial_number").Scope("site_id", "").Page()
	})
	a.Write("POST /api/v1/mdm/devices", "mdm.manage", "mdm.device.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string `json:"name"`
			Platform string `json:"platform"`
			Email    string `json:"user_email"`
			Site     string `json:"site_id"`
			Owner    string `json:"ownership"`
		}{Owner: "company"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Name == "" || !p.IsUUID(in.Site) {
			return nil, p.Invalid("site_id", "ad ve şube zorunlu")
		}
		if err := c.RequireScope(in.Site, nil); err != nil {
			return nil, err
		}
		id, tok, conn := p.NewID(), p.RandomToken(24), "client"
		c.Target("mobile_device", id, in)
		var n int
		if err := c.DB().QueryRow(c, "SELECT count(*) FROM mobile_connectors WHERE (name='apple' AND $1='ios') OR (name='android' AND $1='android' AND public->>'enterprise' IS NOT NULL)", in.Platform).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			conn = map[string]string{"ios": "apple", "android": "android"}[in.Platform]
		}
		if _, err := c.Exec("INSERT INTO mobile_devices(id,name,platform,user_email,site_id,ownership,connector,enroll_hash,enroll_expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '24 hours')", id, in.Name, in.Platform, in.Email, in.Site, in.Owner, conn, p.HashToken(tok)); err != nil {
			return nil, err
		}
		out := map[string]any{"id": id, "name": in.Name, "status": "pending", "connector": conn}
		qr := ""
		switch conn {
		case "apple":
			qr = s.base() + "/enroll/" + tok + ".mobileconfig"
			out["enrollment_url"] = qr
		case "android":
			link, q, err := s.androidEnroll(c, id, in.Owner)
			if err != nil {
				return nil, err
			}
			out["enrollment_url"], qr = link, q
		default:
			out["enrollment_token"], out["enrollment_url"] = tok, a.Cfg.Str("PUBLIC_URL", "https://lms.kurum.local")+"/api/v1/mdm/checkin"
		}
		if qr != "" {
			b, err := qrcode.Encode(qr, qrcode.Low, 512)
			if err != nil {
				return nil, err
			}
			out["qr_png"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
		}
		c.Status(201)
		return out, nil
	})
	// Kayıt süresi dolan ya da hiç tamamlanmayan cihaz silinebilir.
	a.Write("DELETE /api/v1/mdm/devices/{id}", "mdm.manage", "mdm.device.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var site, st string
		if err := c.DB().QueryRow(c, "SELECT site_id,status FROM mobile_devices WHERE id=$1 FOR UPDATE", id).Scan(&site, &st); err != nil {
			return nil, err
		}
		c.Target("mobile_device", id, nil)
		if err := c.RequireScope(site, nil); err != nil {
			return nil, err
		}
		if st == "enrolled" {
			return nil, p.Conflict("Önce cihazı yönetimden çıkarın")
		}
		for _, q := range []string{"DELETE FROM mobile_commands WHERE device_id=$1", "DELETE FROM mobile_assignments WHERE device_id=$1", "DELETE FROM mobile_devices WHERE id=$1"} {
			if _, err := c.Exec(q, id); err != nil {
				return nil, err
			}
		}
		c.Status(204)
		return nil, nil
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
		if err := checkProfile(in.Type, in.Payload); err != nil {
			return nil, err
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
			Bundle   string `json:"bundle_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if _, err := strconv.ParseUint(strings.TrimPrefix(in.Store, "id"), 10, 63); in.Platform == "ios" && err != nil {
			return nil, p.Invalid("store_id", "App Store numarası olmalı (ör. 389801252)")
		}
		if in.Platform == "android" && !strings.Contains(in.Store, ".") {
			return nil, p.Invalid("store_id", "Google Play paket adı olmalı (ör. com.kurum.uygulama)")
		}
		id := p.NewID()
		c.Target("mobile_app", id, in)
		c.Status(201)
		return c.One("INSERT INTO mobile_apps(id,name,platform,store_id,bundle_id) VALUES($1,$2,$3,$4,$5) RETURNING *", id, in.Name, in.Platform, in.Store, in.Bundle)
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
		var site, st, conn, plat string
		if err := c.DB().QueryRow(c, "SELECT site_id,status,connector,platform FROM mobile_devices WHERE id=$1", in.Device).Scan(&site, &st, &conn, &plat); err != nil {
			return nil, err
		}
		if err := c.RequireScope(site, nil); err != nil {
			return nil, err
		}
		if st != "enrolled" {
			return nil, p.Conflict("Cihaz kayıtlı değil")
		}
		kind := in.Type[strings.IndexByte(in.Type, '_')+1:]
		if ref := strings.HasPrefix(in.Type, "install_") || strings.HasPrefix(in.Type, "remove_"); ref {
			if in.Ref == nil {
				return nil, p.Invalid("ref_id", "profil ya da uygulama seçin")
			}
			var target string
			if err := c.DB().QueryRow(c, "SELECT platform FROM mobile_"+map[string]string{"profile": "profiles", "app": "apps"}[kind]+" WHERE id=$1", *in.Ref).Scan(&target); err != nil {
				return nil, err
			}
			if target != "all" && target != plat {
				return nil, p.Conflict("Bu kayıt cihazın platformu için değil")
			}
		}
		if !supported(conn, in.Type) {
			return nil, p.Conflict("Bu komut cihazın platformunda desteklenmiyor")
		}
		if in.Type == "refresh" && conn == "apple" { // cihaz bilgisi iki ayrı Apple komutudur
			if _, err := c.Exec("INSERT INTO mobile_commands(id,device_id,type,initiated_by) VALUES($1,$2,'security_info',$3)", p.NewID(), in.Device, c.P.Email); err != nil {
				return nil, err
			}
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
			if err = c.DB().QueryRow(c, "UPDATE mobile_devices SET status='enrolled', token_hash=$2, enroll_hash=NULL WHERE enroll_hash=$1 AND enroll_expires_at>now() AND connector='client' RETURNING id", p.HashToken(in.Enroll), p.HashToken(tok)).Scan(&id); err != nil {
				return nil, p.Unauthorized("Kayıt anahtarı geçersiz ya da süresi dolmuş")
			}
			out["device_token"] = tok
		} else if err = c.DB().QueryRow(c, "SELECT id FROM mobile_devices WHERE token_hash=$1 AND connector='client' AND status='enrolled' FOR UPDATE", p.HashToken(p.Bearer(c.R))).Scan(&id); err != nil {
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
			var ref *string
			if err := c.DB().QueryRow(c, "UPDATE mobile_commands SET state=$3, result=$4::jsonb, updated_at=now() WHERE id=$1 AND device_id=$2 AND state='sent' RETURNING type,ref_id", r.ID, id, r.State, res).Scan(&typ, &ref); err == pgx.ErrNoRows {
				continue
			} else if err != nil {
				return nil, err
			}
			if r.State == "done" {
				if err := applied(c, c.DB(), id, typ, ref, nil, nil); err != nil {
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

// supported, komutun cihazın bağlantı türünde bir karşılığı olup olmadığını söyler.
func supported(conn, typ string) bool {
	switch typ {
	case "lock", "wipe", "retire", "install_profile", "install_app", "remove_profile", "remove_app", "refresh":
		return conn != "client" || (typ != "remove_profile" && typ != "remove_app" && typ != "refresh" && typ != "retire")
	case "locate":
		return conn != "android"
	case "clear_passcode", "restart", "lost_on", "lost_off":
		return conn != "client"
	}
	return false
}
