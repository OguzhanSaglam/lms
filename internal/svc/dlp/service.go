// Package dlp: USB denetimi ve hassas içerik kuralları. Kurallar agent'a politika olarak dağıtılır.
package dlp

import (
	"context"
	"embed"
	"fmt"
	"regexp"
	"time"

	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "dlp", Migrations: migrations, Init: initService}

type pattern struct {
	Name  string `json:"name"`
	Regex string `json:"regex"`
}

func initService(_ context.Context, a *p.App) error {
	a.TrackDevices(nil)
	a.On(p.TopicTelemetry, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var in struct {
			DeviceID string           `json:"device_id"`
			Samples  []map[string]any `json:"samples"`
		}
		if err := e.Decode(&in); err != nil {
			return err
		}
		str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
		for _, s := range in.Samples {
			if s["kind"] != "dlp" {
				continue
			}
			act := str(s, "action_taken")
			if act != "blocked" {
				act = "reported"
			}
			var pid *string
			if x := str(s, "policy_id"); p.IsUUID(x) {
				pid = &x
			}
			at := e.OccurredAt
			if t, err := time.Parse(time.RFC3339, str(s, "at")); err == nil {
				at = t
			}
			n, _ := s["match_count"].(float64)
			name := str(s, "rule_name")
			if _, err := q.Exec(ctx, "INSERT INTO dlp_events(id,device_id,policy_id,rule_name,action_taken,file_path,file_hash,match_count,details,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", p.NewID(), in.DeviceID, pid, name, act, str(s, "file_path"), str(s, "file_hash"), int(n), s, at); err != nil {
				return err
			}
			var host string
			_ = q.QueryRow(ctx, "SELECT hostname FROM device_refs WHERE device_id=$1", in.DeviceID).Scan(&host)
			sev := "medium"
			if act == "reported" && n > 0 {
				sev = "high" // hassas veri açıkta kaldı
			}
			if err := p.Emit(ctx, q, p.TopicDLPEvent, in.DeviceID, map[string]any{"device_id": in.DeviceID, "hostname": host, "rule_name": name, "action_taken": act, "severity": sev}); err != nil {
				return err
			}
			if err := p.Emit(ctx, q, p.TopicLogRaw, in.DeviceID, map[string]any{"source": "lms-dlp", "type": "json", "received_at": at, "fields": map[string]any{"message": fmt.Sprintf("Veri koruma: %s (%s)", name, act), "event.action": "dlp-match", "event.category": "file", "host.name": host, "device_id": in.DeviceID, "file.path": str(s, "file_path"), "log.source": "lms-dlp"}}); err != nil {
				return err
			}
		}
		return nil
	})
	a.Read("GET /api/v1/dlp/events", "dlp.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT e.*, d.hostname FROM dlp_events e JOIN device_refs d ON d.device_id=e.device_id WHERE true").Eq("device_id", "e.device_id").Eq("action_taken", "e.action_taken").Scope("d.site_id", "d.group_ids").Page()
	})
	a.Read("GET /api/v1/dlp/policies", "dlp.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT * FROM dlp_policies WHERE deleted_at IS NULL").Page()
	})
	a.Write("POST /api/v1/dlp/policies", "dlp.manage", "dlp.policy.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string    `json:"name"`
			Kind     string    `json:"kind"`
			Action   string    `json:"action"`
			Patterns []pattern `json:"patterns"`
			Paths    []string  `json:"paths"`
			Target   p.Target  `json:"target"`
		}{Action: "report", Patterns: []pattern{}, Paths: []string{}}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Name == "" {
			return nil, p.Invalid("name", "zorunlu")
		}
		if in.Kind == "content" {
			if len(in.Patterns) == 0 || len(in.Paths) == 0 {
				return nil, p.Invalid("patterns", "en az bir desen ve klasör gerekli")
			}
			for _, x := range in.Patterns {
				if _, err := regexp.Compile(x.Regex); err != nil || x.Regex == "" {
					return nil, p.Invalid("patterns.regex", x.Name+" geçerli bir düzenli ifade değil")
				}
			}
			if in.Action == "block" {
				return nil, p.Invalid("action", "içerik kuralları yalnızca bildirir")
			}
		}
		id := p.NewID()
		c.Target("dlp_policy", id, in)
		if err := a.Call(c, "endpoint-core", "PUT", "/internal/v1/policies/"+id, map[string]any{"name": a.Cfg.Tr("Veri koruma: ") + in.Name, "type": "dlp", "target": in.Target, "created_by": c.P.Email,
			"definition": map[string]any{"settings": map[string]any{"dlp_policy_id": id, "rule_name": in.Name, "kind": in.Kind, "action": in.Action, "patterns": in.Patterns, "paths": in.Paths}}}, nil); err != nil {
			return nil, err
		}
		c.Status(201)
		return c.One("INSERT INTO dlp_policies(id,name,kind,action,patterns,paths,target) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *", id, in.Name, in.Kind, in.Action, in.Patterns, in.Paths, in.Target)
	})
	a.Write("DELETE /api/v1/dlp/policies/{id}", "dlp.manage", "dlp.policy.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("dlp_policy", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if err := a.Call(c, "endpoint-core", "DELETE", "/internal/v1/policies/"+id, nil, nil); err != nil {
			return nil, err
		}
		return c.One("UPDATE dlp_policies SET deleted_at=now(), name=name||' (silindi '||id||')' WHERE id=$1 AND deleted_at IS NULL RETURNING id", id)
	})
	return nil
}
