// Package endpoint: cihaz kaydı, envanter, gruplar, politikalar, uyumluluk ve agent görev kuyruğu.
package endpoint

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "endpoint-core", Migrations: migrations, Init: initService}

type svc struct{ *p.App }

func initService(_ context.Context, a *p.App) error {
	s := &svc{a}
	s.adminRoutes()
	s.policyRoutes()
	s.agentRoutes()
	a.On(p.TopicInventoryReceived, s.onInventory)
	a.On(p.TopicTaskRequested, s.onTaskRequested)
	a.On(p.TopicTaskCancelled, s.onTaskCancelled)
	a.Every("offline", time.Minute, s.markOffline)
	a.Every("task-expiry", time.Minute, s.expireTasks)
	a.Every("decommission", 10*time.Minute, func(ctx context.Context) error {
		// Kapatma komutunu 24 saat içinde almayan emekli cihazın sertifikası yine de iptal edilir.
		return a.Tx(ctx, func(tx pgx.Tx) error {
			ds, err := p.IntoAll[struct{ ID string }](ctx, tx, "UPDATE devices SET decommissioned_at=now() WHERE status='retired' AND decommissioned_at IS NULL AND retired_at<now()-interval '24 hours' RETURNING id")
			for _, d := range ds {
				if err == nil {
					err = p.Emit(ctx, tx, p.TopicDecommissioned, d.ID, map[string]string{"device_id": d.ID})
				}
			}
			return err
		})
	})
	a.Every("retention", 6*time.Hour, func(ctx context.Context) error {
		_, err := a.DB.Exec(ctx, "DELETE FROM agent_tasks WHERE state IN ('done','failed','expired','cancelled') AND updated_at<now()-interval '90 days'")
		return err
	})
	return nil
}

const deviceCols = `d.id,d.hostname,d.serial_number,d.device_type,d.os_type,d.os_version,d.status,d.compliance_state,d.site_id,s.name AS site_name,d.group_ids,d.last_seen_at,d.last_ip,d.agent_version,d.certificate_expires_at,d.primary_user,d.created_at`

func (s *svc) emitDevice(ctx context.Context, q p.Querier, id string) error {
	b, err := p.One(ctx, q, "SELECT id AS device_id,hostname,site_id,group_ids,os_type,os_version,status,serial_number,primary_user,compliance_state,last_seen_at FROM devices WHERE id=$1", id)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, p.TopicDeviceUpdated, id, b)
}

// device, cihazı kapsam denetimiyle getirir.
func (s *svc) device(c *p.Ctx) (*p.DeviceRef, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	c.Target("device", id, nil)
	var d p.DeviceRef
	if err := c.Into(&d, "SELECT id AS device_id,hostname,site_id,group_ids,os_type,os_version,status,serial_number FROM devices WHERE id=$1 AND deleted_at IS NULL", id); err != nil {
		return nil, err
	}
	return &d, c.RequireScope(d.SiteID, d.GroupIDs)
}

func (s *svc) adminRoutes() {
	s.Read("GET /api/v1/devices", "endpoint.device.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT "+deviceCols+" FROM devices d JOIN sites s ON s.id=d.site_id WHERE d.deleted_at IS NULL").Eq("site_id", "d.site_id").Eq("status", "d.status").Eq("os_type", "d.os_type").
			Eq("compliance_state", "d.compliance_state").Search("search", "d.hostname", "d.serial_number", "d.primary_user").Scope("d.site_id", "d.group_ids").Page()
	})
	s.Read("GET /api/v1/devices/{id}", "endpoint.device.read", func(c *p.Ctx) (any, error) {
		d, err := s.device(c)
		if err != nil {
			return nil, err
		}
		return c.One(`SELECT `+deviceCols+`,
			(SELECT jsonb_build_object('captured_at',captured_at,'hardware',hardware_json,'os',os_json,'network',network_json) FROM inventory_snapshots WHERE device_id=d.id ORDER BY captured_at DESC LIMIT 1) AS inventory,
			coalesce((SELECT jsonb_agg(jsonb_build_object('policy_id',p.id,'name',p.name,'version',p.version,'applied_version',st.applied_version,'state',st.state,'error',st.error) ORDER BY p.name) FROM device_policy_state st JOIN policies p ON p.id=st.policy_id WHERE st.device_id=d.id),'[]') AS policies,
			coalesce((SELECT jsonb_agg(t) FROM (SELECT id,type,state,error,exit_code,source,created_at,updated_at FROM agent_tasks WHERE device_id=d.id ORDER BY id DESC LIMIT 20) t),'[]') AS tasks,
			coalesce((SELECT jsonb_agg(jsonb_build_object('username',username,'last_logon_at',last_logon_at,'is_primary',is_primary)) FROM device_users WHERE device_id=d.id),'[]') AS users
			FROM devices d JOIN sites s ON s.id=d.site_id WHERE d.id=$1`, d.DeviceID)
	})
	s.Read("GET /api/v1/devices/{id}/software", "endpoint.device.read", func(c *p.Ctx) (any, error) {
		d, err := s.device(c)
		if err != nil {
			return nil, err
		}
		return c.Query("SELECT id,name,version,publisher,install_date,source FROM device_software WHERE device_id=$1", d.DeviceID).Search("search", "name", "publisher").Page()
	})
	s.Write("POST /api/v1/devices/{id}/refresh", "endpoint.device.manage", "endpoint.device.refresh", func(c *p.Ctx) (any, error) {
		d, err := s.device(c)
		if err != nil {
			return nil, err
		}
		c.Status(202)
		return map[string]bool{"ok": true}, p.EmitNotify(c, c.DB(), p.Notify{DeviceIDs: []string{d.DeviceID}, Type: "refresh_now"})
	})
	s.Write("POST /api/v1/devices/{id}/retire", "endpoint.device.manage", "endpoint.device.retire", func(c *p.Ctx) (any, error) {
		d, err := s.device(c)
		if err != nil {
			return nil, err
		}
		var in struct {
			RevokeNow bool `json:"revoke_now"` // kayıp/çalıntı cihazda kapatma komutu beklenmez
		}
		if c.R.ContentLength != 0 {
			if err := c.Body(&in); err != nil {
				return nil, err
			}
		}
		if d.Status == "retired" {
			return nil, p.Conflict("Cihaz zaten emekli")
		}
		if _, err := c.Exec("UPDATE devices SET status='retired', retired_at=now(), decommissioned_at=CASE WHEN $2 THEN now() END, updated_at=now() WHERE id=$1", d.DeviceID, in.RevokeNow); err != nil {
			return nil, err
		}
		if err := s.closeTasks(c, c.DB(), "device_id=$1", "cancelled", s.Cfg.Tr("Cihaz emekliye ayrıldı"), d.DeviceID); err != nil {
			return nil, err
		}
		if err := s.syncPolicyState(c, c.DB(), []string{d.DeviceID}); err != nil {
			return nil, err
		}
		if in.RevokeNow {
			if err := c.Emit(p.TopicDecommissioned, d.DeviceID, map[string]string{"device_id": d.DeviceID}); err != nil {
				return nil, err
			}
		} else if err := s.insertTask(c, c.DB(), p.TaskRequest{ID: p.NewID(), DeviceID: d.DeviceID, Type: "agent.decommission", Payload: map[string]any{}, Source: s.Name}); err != nil {
			return nil, err
		}
		return map[string]string{"status": "retired"}, s.emitDevice(c, c.DB(), d.DeviceID)
	})

	const siteSQL = `SELECT s.*, (SELECT count(*) FROM devices WHERE site_id=s.id AND status<>'retired') AS device_count, (SELECT to_jsonb(n) FROM distribution_nodes n WHERE n.id=s.distribution_node_id) AS node FROM sites s WHERE true`
	s.Read("GET /api/v1/sites", "endpoint.device.read", func(c *p.Ctx) (any, error) { return c.Query(siteSQL).Scope("s.id", "").Page() })
	s.Write("POST /api/v1/sites", "endpoint.site.manage", "endpoint.site.create", func(c *p.Ctx) (any, error) {
		in := struct{ Name, Type string }{Type: "branch"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Name) == "" {
			return nil, p.Invalid("name", "zorunlu")
		}
		id := p.NewID()
		c.Target("site", id, in)
		c.Status(201)
		return c.One("INSERT INTO sites(id,name,type) VALUES($1,$2,$3) RETURNING *", id, in.Name, in.Type)
	})
	// Replikasyon politikası merkezden yönetilir: zaman penceresi ve bant genişliği.
	s.Write("PUT /api/v1/sites/{id}/replication", "endpoint.site.manage", "endpoint.site.replication", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			WindowStart   string `json:"window_start"`
			WindowEnd     string `json:"window_end"`
			BandwidthKbps int    `json:"bandwidth_kbps"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("site", id, in)
		if err := c.RequireScope(id, nil); err != nil {
			return nil, err
		}
		if in.BandwidthKbps < 0 || !p.ValidClock(in.WindowStart, true) || !p.ValidClock(in.WindowEnd, true) {
			return nil, p.Invalid("window_start", "SS:DD biçiminde olmalı")
		}
		return c.One("UPDATE distribution_nodes n SET window_start=$2, window_end=$3, bandwidth_kbps=$4 FROM sites s WHERE s.id=$1 AND n.id=s.distribution_node_id RETURNING n.*", id, in.WindowStart, in.WindowEnd, in.BandwidthKbps)
	})

	s.Read("GET /api/v1/groups", "endpoint.device.read", func(c *p.Ctx) (any, error) {
		q := c.Query("SELECT g.*, (SELECT count(*) FROM group_members WHERE group_id=g.id) AS member_count FROM groups g WHERE true")
		if all, _, groups := c.P.Scopes(c.Perm); !all {
			q.And("g.id = ANY(" + q.Arg(groups) + "::uuid[])")
		}
		return q.Page()
	})
	s.Write("POST /api/v1/groups", "endpoint.site.manage", "endpoint.group.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name string `json:"name"`
			Rule Rule   `json:"rule"`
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
		if err := in.Rule.validate(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("group", id, in)
		c.Status(201)
		g, err := c.One("INSERT INTO groups(id,name,rule_json) VALUES($1,$2,$3) RETURNING *", id, in.Name, in.Rule)
		if err != nil {
			return nil, err
		}
		return g, s.recalcGroups(c, c.DB(), nil)
	})
	s.Write("DELETE /api/v1/groups/{id}", "endpoint.site.manage", "endpoint.group.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("group", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if _, err := c.Exec("DELETE FROM policy_assignments WHERE target_type='group' AND target_id=$1", id); err != nil {
			return nil, err
		}
		if n, err := c.Exec("DELETE FROM groups WHERE id=$1", id); err != nil || n == 0 {
			return nil, or(err, p.NotFound("Grup"))
		}
		return map[string]bool{"ok": true}, s.recalcGroups(c, c.DB(), nil)
	})
}

func or(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// ---- Dinamik gruplar ----

type Cond struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Rule, "OS=Windows ve sürüm 11 ile başlar" gibi dinamik grup kuralıdır.
type Rule struct {
	All []Cond `json:"all,omitempty"`
	Any []Cond `json:"any,omitempty"`
}

var ruleFields = map[string]bool{"os_type": true, "os_version": true, "hostname": true, "site_id": true, "device_type": true, "agent_version": true, "primary_user": true}

func (r Rule) validate() error {
	if len(r.All)+len(r.Any) == 0 {
		return p.Invalid("rule", "en az bir koşul gerekli")
	}
	for _, c := range append(append([]Cond{}, r.All...), r.Any...) {
		if !ruleFields[c.Field] {
			return p.Invalid("rule.field", "bilinmeyen alan "+c.Field)
		}
		switch c.Op {
		case "eq", "ne", "contains", "starts_with":
		default:
			return p.Invalid("rule.op", "bilinmeyen koşul "+c.Op)
		}
		if c.Value == "" {
			return p.Invalid("rule.value", "zorunlu")
		}
	}
	return nil
}

func (c Cond) match(d map[string]any) bool {
	v, _ := d[c.Field].(string)
	v, w := strings.ToLower(v), strings.ToLower(c.Value)
	switch c.Op {
	case "eq":
		return v == w
	case "ne":
		return v != w
	case "contains":
		return strings.Contains(v, w)
	case "starts_with":
		return strings.HasPrefix(v, w)
	}
	return false
}

func (r Rule) Match(d map[string]any) bool {
	for _, c := range r.All {
		if !c.match(d) {
			return false
		}
	}
	if len(r.Any) == 0 {
		return true
	}
	for _, c := range r.Any {
		if c.match(d) {
			return true
		}
	}
	return false
}

// recalcGroups, verilen cihazların (nil: hepsinin) üyeliklerini kurallara göre yeniden hesaplar.
func (s *svc) recalcGroups(ctx context.Context, q p.Querier, ids []string) error {
	groups, err := p.IntoAll[struct {
		ID   string `json:"id"`
		Rule Rule   `json:"rule_json"`
	}](ctx, q, "SELECT id,rule_json FROM groups ORDER BY id")
	if err != nil {
		return err
	}
	devs, err := p.IntoAll[map[string]any](ctx, q, "SELECT id,hostname,os_type,os_version,site_id,device_type,agent_version,primary_user,group_ids FROM devices WHERE status<>'retired' AND ($1::uuid[] IS NULL OR id=ANY($1))", ids)
	if err != nil {
		return err
	}
	var changed []string
	for _, d := range devs {
		id, want := d["id"].(string), []string{}
		for _, g := range groups {
			if g.Rule.Match(d) {
				want = append(want, g.ID)
			}
		}
		if fmt.Sprint(d["group_ids"]) == fmt.Sprint(want) {
			continue
		}
		if _, err := q.Exec(ctx, "UPDATE devices SET group_ids=$2, updated_at=now() WHERE id=$1", id, want); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, "DELETE FROM group_members WHERE device_id=$1", id); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, "INSERT INTO group_members SELECT unnest($2::uuid[]), $1", id, want); err != nil {
			return err
		}
		if err := s.emitDevice(ctx, q, id); err != nil {
			return err
		}
		changed = append(changed, id)
	}
	if len(changed) == 0 {
		return nil
	}
	return s.syncPolicyState(ctx, q, changed)
}

// ---- Politikalar ----

func (s *svc) policyRoutes() {
	s.Read("GET /api/v1/policies", "endpoint.policy.read", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT p.*, (SELECT count(*) FROM device_policy_state WHERE policy_id=p.id AND state='compliant' AND applied_version=p.version) AS compliant_count,
			(SELECT count(*) FROM device_policy_state WHERE policy_id=p.id AND state='non_compliant') AS non_compliant_count,
			coalesce((SELECT jsonb_agg(jsonb_build_object('target_type',target_type,'target_id',target_id,'os_type',os_type)) FROM policy_assignments WHERE policy_id=p.id),'[]') AS assignments
			FROM policies p WHERE p.is_active`).Eq("type", "p.type").Search("search", "p.name").Page()
	})
	type polIn struct {
		Name       string          `json:"name"`
		Type       string          `json:"type"`
		Definition json.RawMessage `json:"definition"`
	}
	read := func(c *p.Ctx) (in polIn, err error) {
		if err = c.Body(&in); err != nil {
			return
		}
		if err = c.RequireGlobal(); err != nil {
			return
		}
		if strings.TrimSpace(in.Name) == "" {
			return in, p.Invalid("name", "zorunlu")
		}
		var def struct {
			Settings map[string]any `json:"settings"`
		}
		if json.Unmarshal(in.Definition, &def) != nil || def.Settings == nil {
			return in, p.Invalid("definition", "settings nesnesi içermeli")
		}
		return
	}
	s.Write("POST /api/v1/policies", "endpoint.policy.manage", "endpoint.policy.create", func(c *p.Ctx) (any, error) {
		in, err := read(c)
		if err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("policy", id, in)
		c.Status(201)
		b, err := c.One("INSERT INTO policies(id,name,type,definition) VALUES($1,$2,$3,$4) RETURNING *", id, in.Name, in.Type, string(in.Definition))
		if err != nil {
			return nil, err
		}
		_, err = c.Exec("INSERT INTO policy_versions VALUES($1,1,$2,$3)", id, string(in.Definition), c.P.Email)
		return b, err
	})
	s.Write("PUT /api/v1/policies/{id}", "endpoint.policy.manage", "endpoint.policy.publish", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		in, err := read(c)
		if err != nil {
			return nil, err
		}
		c.Target("policy", id, in)
		b, err := c.One("UPDATE policies SET name=$2, definition=$3, version=version+1, updated_at=now() WHERE id=$1 AND is_active RETURNING *", id, in.Name, string(in.Definition))
		if err != nil {
			return nil, err
		}
		if _, err := c.Exec("INSERT INTO policy_versions SELECT id,version,definition,$2 FROM policies WHERE id=$1", id, c.P.Email); err != nil {
			return nil, err
		}
		return b, s.policyChanged(c, id)
	})
	s.Write("DELETE /api/v1/policies/{id}", "endpoint.policy.manage", "endpoint.policy.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("policy", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if n, err := c.Exec("UPDATE policies SET is_active=false, name=name||' (silindi '||id||')' WHERE id=$1 AND is_active", id); err != nil || n == 0 {
			return nil, or(err, p.NotFound("Politika"))
		}
		return map[string]bool{"ok": true}, s.policyChanged(c, id)
	})
	s.Write("POST /api/v1/policies/{id}/assign", "endpoint.policy.manage", "endpoint.policy.assign", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			Target  p.Target `json:"target"`
			Replace bool     `json:"replace"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("policy", id, in)
		t := in.Target
		if t.Type == "all" || t.Type == "group" || in.Replace {
			err = c.RequireGlobal()
		} else if len(t.IDs) == 0 {
			err = p.Invalid("target.ids", "en az bir hedef seçin")
		}
		if err != nil {
			return nil, err
		}
		ids := []*string{nil}
		if t.Type != "all" {
			ids = nil
			for _, x := range t.IDs {
				if !p.IsUUID(x) {
					return nil, p.Invalid("target.ids", "geçersiz kimlik")
				}
				site, groups := x, []string{}
				if t.Type == "device" {
					if err := c.DB().QueryRow(c, "SELECT site_id,group_ids FROM devices WHERE id=$1 AND status<>'retired'", x).Scan(&site, &groups); err != nil {
						return nil, err
					}
				}
				if t.Type != "group" {
					if err := c.RequireScope(site, groups); err != nil {
						return nil, err
					}
				}
				ids = append(ids, &x)
			}
		}
		if in.Replace {
			if _, err := c.Exec("DELETE FROM policy_assignments WHERE policy_id=$1", id); err != nil {
				return nil, err
			}
		}
		for _, x := range ids {
			if _, err := c.Exec("INSERT INTO policy_assignments VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", id, t.Type, x, t.OS); err != nil {
				return nil, err
			}
		}
		return map[string]bool{"ok": true}, s.policyChanged(c, id)
	})
	// Diğer servislerin (dlp) yayımladığı politikalar; yetki ve denetim çağıran serviste uygulanır.
	s.Internal("PUT /internal/v1/policies/{id}", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			polIn
			Target    p.Target `json:"target"`
			CreatedBy string   `json:"created_by"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if _, err := c.Exec("INSERT INTO policies(id,name,type,definition) VALUES($1,$2,$3,$4::jsonb) ON CONFLICT (id) DO UPDATE SET name=excluded.name, definition=excluded.definition, version=policies.version+1, updated_at=now()", id, in.Name, in.Type, string(in.Definition)); err != nil {
			return nil, err
		}
		if _, err := c.Exec("INSERT INTO policy_versions SELECT id,version,definition,$2 FROM policies WHERE id=$1", id, in.CreatedBy); err != nil {
			return nil, err
		}
		if _, err := c.Exec("DELETE FROM policy_assignments WHERE policy_id=$1", id); err != nil {
			return nil, err
		}
		ids := []*string{nil}
		if in.Target.Type != "all" {
			ids = nil
			for _, x := range in.Target.IDs {
				ids = append(ids, &x)
			}
		}
		for _, x := range ids {
			if _, err := c.Exec("INSERT INTO policy_assignments VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", id, in.Target.Type, x, in.Target.OS); err != nil {
				return nil, err
			}
		}
		return map[string]bool{"ok": true}, s.policyChanged(c, id)
	})
	s.Internal("DELETE /internal/v1/policies/{id}", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE policies SET is_active=false, name=name||' (silindi '||id||')' WHERE id=$1 AND is_active", id); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.policyChanged(c, id)
	})
	s.Read("GET /api/v1/policies/{id}/compliance", "endpoint.policy.read", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		all, sites, groups := c.P.Scopes(c.Perm)
		return c.One(`WITH st AS (SELECT st.*, d.hostname, st.applied_version<p.version AS stale FROM device_policy_state st JOIN policies p ON p.id=st.policy_id JOIN devices d ON d.id=st.device_id WHERE st.policy_id=$1 AND ($2 OR d.site_id=ANY($3::uuid[]) OR d.group_ids && $4::uuid[]))
			SELECT count(*) FILTER (WHERE state='compliant' AND NOT stale) AS compliant, count(*) FILTER (WHERE state='non_compliant') AS non_compliant, count(*) FILTER (WHERE state='pending' OR (state='compliant' AND stale)) AS pending,
			coalesce((SELECT jsonb_agg(jsonb_build_object('id',device_id,'hostname',hostname,'error',error)) FROM (SELECT * FROM st WHERE state='non_compliant' ORDER BY hostname LIMIT 200) x),'[]') AS failing FROM st`, id, all, sites, groups)
	})
}

// policyChanged, atama ya da sürüm değişince etkilenen cihazların durumunu günceller ve haber verir.
func (s *svc) policyChanged(c *p.Ctx, id string) error {
	q := c.DB()
	devs, err := p.IntoAll[struct{ ID string }](c, q, "SELECT device_id AS id FROM device_effective_policies WHERE policy_id=$1 UNION SELECT device_id FROM device_policy_state WHERE policy_id=$1", id)
	if err != nil || len(devs) == 0 {
		return err
	}
	ids := make([]string, len(devs))
	for i, d := range devs {
		ids[i] = d.ID
	}
	if err := s.syncPolicyState(c, q, ids); err != nil {
		return err
	}
	return p.EmitNotify(c, q, p.Notify{DeviceIDs: ids, Type: "refresh_now", SpreadSec: min(600, len(ids)/5)})
}

// syncPolicyState, cihazların etkin politika kümesini durum tablosuyla eşitler.
func (s *svc) syncPolicyState(ctx context.Context, q p.Querier, ids []string) error {
	if _, err := q.Exec(ctx, "DELETE FROM device_policy_state st WHERE device_id=ANY($1) AND NOT EXISTS (SELECT 1 FROM device_effective_policies e WHERE e.device_id=st.device_id AND e.policy_id=st.policy_id)", ids); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "INSERT INTO device_policy_state(device_id,policy_id) SELECT device_id,policy_id FROM device_effective_policies WHERE device_id=ANY($1) ON CONFLICT DO NOTHING", ids); err != nil {
		return err
	}
	return s.recompute(ctx, q, ids)
}

// recompute, cihaz uyumluluğunu politika durumlarından türetir; değişenler için olay yayımlar.
func (s *svc) recompute(ctx context.Context, q p.Querier, ids []string) error {
	changed, err := p.IntoAll[map[string]any](ctx, q, `UPDATE devices d SET compliance_state=n.state, updated_at=now() FROM (
		SELECT d.id, CASE WHEN bool_or(st.state='non_compliant') THEN 'non_compliant' WHEN bool_or(st.state='pending' OR st.applied_version<p.version) THEN 'pending' ELSE 'compliant' END AS state
		FROM devices d LEFT JOIN device_policy_state st ON st.device_id=d.id LEFT JOIN policies p ON p.id=st.policy_id WHERE d.id=ANY($1) GROUP BY d.id) n
		WHERE d.id=n.id AND d.compliance_state<>n.state RETURNING d.id AS device_id, d.hostname, d.site_id, d.compliance_state AS state`, ids)
	if err != nil {
		return err
	}
	for _, d := range changed {
		id := d["device_id"].(string)
		if d["state"] == "non_compliant" {
			var pid, name, e string
			if err := q.QueryRow(ctx, "SELECT p.id,p.name,st.error FROM device_policy_state st JOIN policies p ON p.id=st.policy_id WHERE st.device_id=$1 AND st.state='non_compliant' ORDER BY st.last_applied_at DESC NULLS LAST LIMIT 1", id).Scan(&pid, &name, &e); err == nil {
				d["policy_id"], d["policy_name"], d["error"] = pid, name, e
			}
		}
		if err := p.Emit(ctx, q, p.TopicComplianceChanged, id, d); err != nil {
			return err
		}
		if err := s.emitDevice(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) markOffline(ctx context.Context) error {
	return s.Tx(ctx, func(tx pgx.Tx) error {
		ds, err := p.IntoAll[struct{ ID string }](ctx, tx, "UPDATE devices SET status='offline', updated_at=now() WHERE status='active' AND last_seen_at<now()-make_interval(secs=>$1) RETURNING id", s.Cfg.Dur("OFFLINE_AFTER", 3*time.Hour).Seconds())
		if err != nil {
			return err
		}
		for _, d := range ds {
			if err := s.emitDevice(ctx, tx, d.ID); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "UPDATE distribution_nodes SET status='offline' WHERE status='active' AND last_report_at<now()-interval '30 minutes'")
		return err
	})
}
