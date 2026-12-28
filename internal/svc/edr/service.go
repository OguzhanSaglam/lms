// Package edr: uç nokta telemetrisi, tespit kuralları ve müdahale komutları.
package edr

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "edr", Migrations: migrations, Init: initService}

type svc struct{ *p.App }

type cond struct {
	Field string   `json:"field"`
	Op    string   `json:"op"` // eq | in | contains | contains_all | regex yok: kurallar hızlı ve öngörülebilir kalır
	Value []string `json:"value"`
}

type rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Conds    []cond `json:"conditions"`
	Auto     string `json:"auto_action"`
}

var seeds = []struct{ name, sev, conds string }{
	{"Office belgesinden komut yorumlayıcı başlatıldı", "high", `[{"field":"parent","op":"in","value":["winword.exe","excel.exe","powerpnt.exe","outlook.exe"]},{"field":"name","op":"in","value":["powershell.exe","cmd.exe","wscript.exe","mshta.exe","cscript.exe"]}]`},
	{"Yedek kopyalar silinmeye çalışıldı", "critical", `[{"field":"cmdline","op":"contains","value":["vssadmin delete shadows","wmic shadowcopy delete","vssadmin.exe delete shadows"]}]`},
	{"Gizlenmiş PowerShell komutu", "high", `[{"field":"name","op":"in","value":["powershell.exe","pwsh.exe"]},{"field":"cmdline","op":"contains","value":[" -enc "," -encodedcommand "," -e jab"]}]`},
	{"Kimlik bilgisi dökme aracı", "critical", `[{"field":"cmdline","op":"contains","value":["sekurlsa::","lsadump::","procdump -ma lsass","comsvcs.dll, minidump"]}]`},
	{"Ters kabuk bağlantısı", "critical", `[{"field":"cmdline","op":"contains","value":["/dev/tcp/","nc -e /bin","ncat -e ","bash -i >&"]}]`},
	{"macOS anahtar zinciri dökülmeye çalışıldı", "critical", `[{"field":"cmdline","op":"contains","value":["security dump-keychain","shadowhashdata","login.keychain-db /tmp"]}]`},
}

func match(cs []cond, s map[string]any) bool {
	for _, c := range cs {
		have := strings.ToLower(fmt.Sprint(s[c.Field]))
		ok := c.Op == "contains_all"
		for _, v := range c.Value {
			v = strings.ToLower(v)
			switch c.Op {
			case "eq", "in":
				ok = ok || have == v
			case "contains":
				ok = ok || strings.Contains(have, v)
			case "contains_all":
				ok = ok && strings.Contains(have, v)
			}
		}
		if !ok {
			return false
		}
	}
	return len(cs) > 0
}

func initService(ctx context.Context, a *p.App) error {
	s := &svc{a}
	fresh, err := a.Empty(ctx, "detection_rules")
	if err != nil {
		return err
	}
	for _, r := range seeds {
		if !fresh {
			break
		}
		if _, err := a.DB.Exec(ctx, "INSERT INTO detection_rules(id,name,severity,conditions) VALUES($1,$2,$3,$4::jsonb) ON CONFLICT DO NOTHING", p.NewID(), a.Cfg.Tr(r.name), r.sev, r.conds); err != nil {
			return err
		}
	}
	a.TrackDevices(nil)
	a.On(p.TopicTelemetry, s.onTelemetry)
	a.OnTaskUpdate(func(ctx context.Context, q p.Querier, u p.TaskUpdate) error {
		var act string
		var threat *string
		if err := q.QueryRow(ctx, "UPDATE containment_actions SET state=$2, error=$3, finished_at=CASE WHEN $4 THEN now() END WHERE id=$1 RETURNING action,threat_id::text", u.SourceRef, u.State, u.Error, u.Terminal()).Scan(&act, &threat); err != nil {
			return err
		}
		if u.State != "done" {
			return nil
		}
		st, from := "contained", "open"
		if act == "unisolate" {
			st, from = "open", "contained"
		}
		if _, err := q.Exec(ctx, "UPDATE threats SET status=$2 WHERE status=$3 AND (id::text=$4 OR ($4='' AND device_id=$1))", u.DeviceID, st, from, deref(threat)); err != nil {
			return err
		}
		return s.emitCount(ctx, q, u.DeviceID)
	})
	a.Read("GET /api/v1/edr/threats", "edr.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT t.*, d.hostname FROM threats t JOIN device_refs d ON d.device_id=t.device_id WHERE true").Eq("status", "t.status").Eq("severity", "t.severity").Eq("device_id", "t.device_id").Scope("d.site_id", "d.group_ids").Page()
	})
	a.Write("POST /api/v1/edr/threats/{id}/resolve", "edr.contain", "edr.threat.resolve", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("threat", id, nil)
		var dev string
		if err := c.DB().QueryRow(c, "UPDATE threats SET status='resolved', resolved_by=$2 WHERE id=$1 AND status<>'resolved' RETURNING device_id", id, c.P.Email).Scan(&dev); err != nil {
			return nil, err
		}
		if _, err := c.Device(dev); err != nil {
			return nil, err
		}
		return map[string]string{"status": "resolved"}, s.emitCount(c, c.DB(), dev)
	})
	a.Read("GET /api/v1/edr/containment", "edr.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT x.*, d.hostname FROM containment_actions x JOIN device_refs d ON d.device_id=x.device_id WHERE true").Eq("device_id", "x.device_id").Scope("d.site_id", "d.group_ids").Page()
	})
	a.Write("POST /api/v1/edr/containment", "edr.contain", "edr.containment.start", func(c *p.Ctx) (any, error) {
		var in struct {
			Device string  `json:"device_id"`
			Threat *string `json:"threat_id"`
			Action string  `json:"action"`
			PID    *int    `json:"pid"`
			Reason string  `json:"reason"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("device", in.Device, in)
		d, err := c.Device(in.Device)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Reason) == "" {
			return nil, p.Invalid("reason", "gerekçe yazın")
		}
		if in.Action == "kill_process" && (in.PID == nil || *in.PID < 2) {
			return nil, p.Invalid("pid", "süreç numarası gerekli")
		}
		id, err := s.contain(c, c.DB(), d.DeviceID, in.Threat, in.Action, in.PID, in.Reason, c.P.Email)
		if err != nil {
			return nil, err
		}
		c.Status(202)
		return c.One("SELECT * FROM containment_actions WHERE id=$1", id)
	})
	a.Read("GET /api/v1/edr/rules", "edr.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM detection_rules WHERE true").Page() })
	a.Write("POST /api/v1/edr/rules", "edr.contain", "edr.rule.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
			Conds    []cond `json:"conditions"`
			Auto     string `json:"auto_action"`
		}{Severity: "high", Auto: "none"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Name == "" || len(in.Conds) == 0 {
			return nil, p.Invalid("conditions", "ad ve en az bir koşul gerekli")
		}
		for _, x := range in.Conds {
			if x.Op != "eq" && x.Op != "in" && x.Op != "contains" && x.Op != "contains_all" || x.Field == "" || len(x.Value) == 0 {
				return nil, p.Invalid("conditions", "alan, işlem ve değer geçersiz")
			}
		}
		id := p.NewID()
		c.Target("edr_rule", id, in)
		c.Status(201)
		return c.One("INSERT INTO detection_rules(id,name,severity,conditions,auto_action) VALUES($1,$2,$3,$4,$5) RETURNING *", id, in.Name, in.Severity, in.Conds, in.Auto)
	})
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *svc) contain(ctx context.Context, q p.Querier, dev string, threat *string, act string, pid *int, reason, by string) (string, error) {
	id := p.NewID()
	if _, err := q.Exec(ctx, "INSERT INTO containment_actions(id,device_id,threat_id,action,pid,reason,initiated_by) VALUES($1,$2,$3,$4,$5,$6,$7)", id, dev, threat, act, pid, reason, by); err != nil {
		return "", err
	}
	dl := time.Now().Add(24 * time.Hour)
	_, err := s.RequestTask(ctx, q, p.TaskRequest{DeviceID: dev, Type: "edr." + act, Payload: map[string]any{"pid": pid, "reason": reason}, SourceRef: id, Deadline: &dl, Urgent: true})
	return id, err
}

// emitCount, cihazdaki açık tehdit sayısını raporlama için yayımlar.
func (s *svc) emitCount(ctx context.Context, q p.Querier, dev string) error {
	b, err := p.One(ctx, q, "SELECT $1::uuid AS device_id, count(*) AS open_threats FROM threats WHERE device_id=$1 AND status='open'", dev)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, p.TopicThreatSummary, dev, b)
}

func (s *svc) onTelemetry(ctx context.Context, q p.Querier, e *p.Event) error {
	var in struct {
		DeviceID string           `json:"device_id"`
		Samples  []map[string]any `json:"samples"`
	}
	if err := e.Decode(&in); err != nil {
		return err
	}
	var rules []rule
	host := ""
	for _, sm := range in.Samples {
		k, _ := sm["kind"].(string)
		if k != "process" && k != "file" && k != "network" {
			continue
		}
		if rules == nil {
			var err error
			if rules, err = p.IntoAll[rule](ctx, q, "SELECT * FROM detection_rules WHERE is_active"); err != nil {
				return err
			}
			_ = q.QueryRow(ctx, "SELECT hostname FROM device_refs WHERE device_id=$1", in.DeviceID).Scan(&host)
		}
		for _, r := range rules {
			if !match(r.Conds, sm) {
				continue
			}
			at := e.OccurredAt
			if t, err := time.Parse(time.RFC3339, fmt.Sprint(sm["at"])); err == nil && t.Before(time.Now().Add(time.Minute)) {
				at = t
			}
			id, created := p.NewID(), false
			if err := q.QueryRow(ctx, `INSERT INTO threats(id,device_id,rule_id,title,threat_type,severity,sample,dedupe_key,detected_at,last_seen_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
				ON CONFLICT (dedupe_key) WHERE status<>'resolved' DO UPDATE SET occurrences=threats.occurrences+1, last_seen_at=greatest(threats.last_seen_at,excluded.last_seen_at) RETURNING id, xmax=0`, id, in.DeviceID, r.ID, r.Name, k, r.Severity, sm, in.DeviceID+"|"+r.ID, at).Scan(&id, &created); err != nil {
				return err
			}
			b, _ := json.Marshal(sm["cmdline"])
			fields := map[string]any{"message": r.Name + ": " + strings.Trim(string(b), `"`), "event.action": "threat-detected", "event.category": "malware", "event.outcome": "success", "host.name": host, "device_id": in.DeviceID, "process.name": sm["name"], "user.name": sm["user"], "log.source": "lms-edr"}
			if err := p.Emit(ctx, q, p.TopicLogRaw, in.DeviceID, map[string]any{"source": "lms-edr", "type": "json", "received_at": at, "fields": fields}); err != nil {
				return err
			}
			if !created {
				continue
			}
			var open int
			if err := q.QueryRow(ctx, "SELECT count(*) FROM threats WHERE device_id=$1 AND status='open'", in.DeviceID).Scan(&open); err != nil {
				return err
			}
			if err := p.Emit(ctx, q, p.TopicThreat, in.DeviceID, map[string]any{"threat_id": id, "device_id": in.DeviceID, "hostname": host, "title": r.Name, "threat_type": k, "severity": r.Severity, "cmdline": sm["cmdline"], "open_threats": open}); err != nil {
				return err
			}
			if r.Auto != "none" && r.Auto != "" {
				var pid *int
				if f, ok := sm["pid"].(float64); ok {
					n := int(f)
					pid = &n
				}
				if _, err := s.contain(ctx, q, in.DeviceID, &id, r.Auto, pid, "Otomatik: "+r.Name, "otomasyon"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
