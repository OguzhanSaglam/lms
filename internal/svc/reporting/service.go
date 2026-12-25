// Package reporting: olaylardan beslenen analitik izdüşüm, filo görünümü ve zamanlanmış raporlar.
package reporting

import (
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "reporting", Migrations: migrations, Init: initService}

type svc struct{ *p.App }

// upsert, cihaz olgusunun tek alan grubunu günceller.
func fact(ctx context.Context, q p.Querier, dev string, cols string, args ...any) error {
	names := strings.Split(cols, ",")
	ph, set := []string{"$1"}, []string{}
	for i, n := range names {
		ph = append(ph, "$"+strconv.Itoa(i+2))
		set = append(set, n+"=excluded."+n)
	}
	_, err := q.Exec(ctx, "INSERT INTO device_facts(device_id,"+cols+") VALUES("+strings.Join(ph, ",")+") ON CONFLICT (device_id) DO UPDATE SET "+strings.Join(set, ","), append([]any{dev}, args...)...)
	return err
}

func initService(_ context.Context, a *p.App) error {
	s := &svc{a}
	a.TrackDevices(nil)
	a.On(p.TopicDeviceUpdated, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ID   string     `json:"device_id"`
			Comp string     `json:"compliance_state"`
			User *string    `json:"primary_user"`
			Seen *time.Time `json:"last_seen_at"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return fact(ctx, q, d.ID, "compliance_state,primary_user,last_seen_at", d.Comp, d.User, d.Seen)
	})
	a.On(p.TopicScanCompleted, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ID   string `json:"device_id"`
			Crit int    `json:"missing_critical"`
			High int    `json:"missing_high"`
			All  int    `json:"missing_count"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return fact(ctx, q, d.ID, "scanned_at,missing_critical,missing_high,missing_count", e.OccurredAt, d.Crit, d.High, d.All)
	})
	onVuln := func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ID   string `json:"device_id"`
			Crit int    `json:"open_critical"`
			High int    `json:"open_high"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return fact(ctx, q, d.ID, "vuln_critical,vuln_high", d.Crit, d.High)
	}
	a.On(p.TopicVulnFound, onVuln)
	a.On(p.TopicVulnRemediated, onVuln)
	onThreat := func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ID string `json:"device_id"`
			N  int    `json:"open_threats"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return fact(ctx, q, d.ID, "open_threats", d.N)
	}
	a.On(p.TopicThreat, onThreat)
	a.On(p.TopicThreatSummary, onThreat)
	a.On(p.TopicDexScore, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ID    string  `json:"device_id"`
			Score float64 `json:"score"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		return fact(ctx, q, d.ID, "dex_score", d.Score)
	})
	onTicket := func(ctx context.Context, q p.Querier, e *p.Event) error {
		var t struct {
			ID       string     `json:"ticket_id"`
			No       string     `json:"ticket_no"`
			Type     string     `json:"type"`
			Title    string     `json:"title"`
			Priority string     `json:"priority"`
			Status   string     `json:"status"`
			Site     *string    `json:"site_id"`
			Created  time.Time  `json:"created_at"`
			Resolved *time.Time `json:"resolved_at"`
			Due      *time.Time `json:"due_at"`
		}
		if err := e.Decode(&t); err != nil {
			return err
		}
		_, err := q.Exec(ctx, "INSERT INTO ticket_facts VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (ticket_id) DO UPDATE SET priority=excluded.priority, status=excluded.status, resolved_at=excluded.resolved_at, due_at=excluded.due_at, seen_at=excluded.seen_at WHERE excluded.seen_at>=ticket_facts.seen_at",
			t.ID, t.No, t.Type, t.Title, t.Priority, t.Status, t.Site, t.Created, t.Resolved, t.Due, e.OccurredAt)
		return err
	}
	a.On(p.TopicTicketCreated, onTicket)
	a.On(p.TopicTicketUpdated, onTicket)

	a.Read("GET /api/v1/reports/fleet", "report.read", func(c *p.Ctx) (any, error) {
		all, sites, groups := c.P.Scopes(c.Perm)
		var ss []json.RawMessage
		if err := a.Call(c, "endpoint-core", "GET", "/internal/v1/sites", nil, &ss); err != nil {
			return nil, err
		}
		// 0 sağlam, 1 dikkat, 2 kritik, 3 çevrimdışı/bilinmiyor
		b, err := c.One(`SELECT coalesce(jsonb_agg(jsonb_build_array(d.device_id,d.hostname,d.site_id,d.os_type, CASE WHEN d.status='offline' THEN 3 ELSE 0 END, CASE f.compliance_state WHEN 'non_compliant' THEN 2 WHEN 'pending' THEN 1 ELSE 0 END,
			CASE WHEN f.scanned_at IS NULL THEN 3 WHEN f.missing_critical>0 THEN 2 WHEN f.missing_high>0 THEN 1 ELSE 0 END, CASE WHEN f.open_threats>0 OR f.vuln_critical>0 THEN 2 WHEN f.vuln_high>0 THEN 1 ELSE 0 END) ORDER BY d.device_id),'[]') AS devices
			FROM device_refs d LEFT JOIN device_facts f ON f.device_id=d.device_id WHERE d.status<>'retired' AND ($1 OR d.site_id=ANY($2::uuid[]) OR d.group_ids && $3::uuid[])`, all, sites, groups)
		if err != nil {
			return nil, err
		}
		var x struct{ Devices json.RawMessage }
		_ = json.Unmarshal(b, &x)
		return map[string]any{"generated_at": time.Now().UTC(), "sites": ss, "devices": x.Devices}, nil
	})
	a.Read("GET /api/v1/reports/overview", "report.read", func(c *p.Ctx) (any, error) {
		all, sites, _ := c.P.Scopes(c.Perm)
		return c.One(`SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('day',day,'value',round(100.0*ok/greatest(n,1),1)) ORDER BY day) FROM (SELECT day,sum(compliant) AS ok,sum(total) AS n FROM patch_daily WHERE day>current_date-90 AND ($1 OR site_id=ANY($2::uuid[])) GROUP BY day) x WHERE n>0),'[]') AS patch_trend,
			CASE WHEN EXISTS (SELECT 1 FROM ticket_facts WHERE $1 OR site_id=ANY($2::uuid[])) THEN (SELECT jsonb_agg(jsonb_build_object('day',g.d::date,'opened',(SELECT count(*) FROM ticket_facts t WHERE t.created_at>=g.d AND t.created_at<g.d+interval '1 day' AND ($1 OR t.site_id=ANY($2::uuid[]))),
			'resolved',(SELECT count(*) FROM ticket_facts t WHERE t.resolved_at>=g.d AND t.resolved_at<g.d+interval '1 day' AND ($1 OR t.site_id=ANY($2::uuid[])))) ORDER BY g.d) FROM generate_series(current_date-13,current_date,'1 day') g(d)) ELSE '[]' END AS ticket_flow`, all, sites)
	})
	const defSQL = "SELECT id,name,kind,schedule,recipients,next_run_at,last_run_at,last_run_id,created_at FROM report_definitions WHERE deleted_at IS NULL"
	a.Read("GET /api/v1/report-definitions", "report.read", func(c *p.Ctx) (any, error) { return c.Query(defSQL).Page() })
	a.Write("POST /api/v1/report-definitions", "report.manage", "report.definition.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name       string   `json:"name"`
			Kind       string   `json:"kind"`
			Schedule   string   `json:"schedule"`
			Recipients []string `json:"recipients"`
		}{Schedule: "none", Recipients: []string{}}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil { // rapor tüm kurumu kapsar
			return nil, err
		}
		if in.Name == "" {
			return nil, p.Invalid("name", "zorunlu")
		}
		for _, r := range in.Recipients {
			if _, err := mail.ParseAddress(r); err != nil {
				return nil, p.Invalid("recipients", r+" geçerli bir e-posta değil")
			}
		}
		id := p.NewID()
		c.Target("report_definition", id, in)
		c.Status(201)
		return c.One("INSERT INTO report_definitions(id,name,kind,schedule,recipients,next_run_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *", id, in.Name, in.Kind, in.Schedule, in.Recipients, s.next(in.Schedule, time.Now()), c.P.Email)
	})
	a.Write("DELETE /api/v1/report-definitions/{id}", "report.manage", "report.definition.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("report_definition", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		return c.One("UPDATE report_definitions SET deleted_at=now(), name=name||' (silindi '||id||')' WHERE id=$1 AND deleted_at IS NULL RETURNING id", id)
	})
	a.Write("POST /api/v1/report-definitions/{id}/run", "report.read", "report.run", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("report_definition", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		run, _, err := s.run(c, c.DB(), id)
		return map[string]string{"run_id": run}, err
	})
	a.Read("GET /api/v1/report-runs/{id}", "report.read", func(c *p.Ctx) (any, error) {
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.One("SELECT * FROM report_runs WHERE id=$1", id)
	})
	a.Every("daily", a.Cfg.Dur("SNAPSHOT_INTERVAL", 15*time.Minute), func(ctx context.Context) error {
		// Kritik ve yüksek önemde eksiği olmayan cihaz uyumludur (docs/00: hedef %95).
		_, err := a.DB.Exec(ctx, `INSERT INTO patch_daily SELECT current_date, d.site_id, count(*) FILTER (WHERE f.missing_critical=0 AND f.missing_high=0), count(*) FROM device_refs d JOIN device_facts f ON f.device_id=d.device_id WHERE d.status<>'retired' AND f.scanned_at IS NOT NULL AND d.site_id IS NOT NULL GROUP BY d.site_id
			ON CONFLICT (day,site_id) DO UPDATE SET compliant=excluded.compliant, total=excluded.total`)
		return err
	})
	a.Every("schedule", time.Minute, func(ctx context.Context) error {
		due, err := p.IntoAll[struct {
			ID, Name, Schedule string
			Recipients         []string
		}](ctx, a.DB, "SELECT id,name,schedule,recipients FROM report_definitions WHERE deleted_at IS NULL AND next_run_at<=now()")
		if err != nil {
			return err
		}
		for _, d := range due {
			if err := a.Tx(ctx, func(tx pgx.Tx) error {
				_, body, err := s.run(ctx, tx, d.ID)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE report_definitions SET next_run_at=$2 WHERE id=$1", d.ID, s.next(d.Schedule, time.Now())); err != nil {
					return err
				}
				if len(d.Recipients) == 0 {
					return nil
				}
				return a.Call(ctx, "notification", "POST", "/internal/v1/emails", map[string]any{"to": d.Recipients, "title": a.Cfg.Tr("LMS raporu: ") + d.Name, "body": a.Cfg.Tr("Zamanlanmış raporunuz ektedir."), "attachment_name": d.Name + ".csv", "attachment": []byte("\ufeff" + body)}, nil)
			}); err != nil {
				a.Log.ErrorContext(ctx, "zamanlanmış rapor üretilemedi", "report", d.ID, "err", err)
			}
		}
		_, err = a.DB.Exec(ctx, "DELETE FROM report_runs r WHERE created_at<now()-interval '1 year' AND NOT EXISTS (SELECT 1 FROM report_definitions WHERE last_run_id=r.id)")
		return err
	})
	return nil
}

// next, bir sonraki çalışma anıdır (kurum saatiyle 07:00).
func (s *svc) next(schedule string, now time.Time) *time.Time {
	loc, err := time.LoadLocation(s.Cfg.Str("BUSINESS_TZ", "Europe/Istanbul"))
	if err != nil {
		loc = time.UTC
	}
	n := now.In(loc)
	t := time.Date(n.Year(), n.Month(), n.Day(), 7, 0, 0, 0, loc)
	switch schedule {
	case "daily":
		if !t.After(n) {
			t = t.AddDate(0, 0, 1)
		}
	case "weekly":
		for t.Weekday() != time.Monday || !t.After(n) {
			t = t.AddDate(0, 0, 1)
		}
	case "monthly":
		if t = time.Date(n.Year(), n.Month(), 1, 7, 0, 0, 0, loc); !t.After(n) {
			t = t.AddDate(0, 1, 0)
		}
	default:
		return nil
	}
	u := t.UTC()
	return &u
}

// cell, hesap tablosunda formül olarak çalışabilecek değerleri etkisizleştirir (CSV injection).
func cell(v any) string {
	s := ""
	switch x := v.(type) {
	case nil:
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "Evet"
		}
		return "Hayır"
	default:
		s = fmt.Sprint(x)
	}
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	return s
}

func (s *svc) run(ctx context.Context, q p.Querier, id string) (string, string, error) {
	var kind string
	if err := q.QueryRow(ctx, "SELECT kind FROM report_definitions WHERE id=$1 AND deleted_at IS NULL", id).Scan(&kind); err != nil {
		return "", "", err
	}
	const dev = "FROM device_refs d LEFT JOIN device_facts f ON f.device_id=d.device_id WHERE d.status<>'retired' ORDER BY d.hostname"
	var cols [][2]string // başlık, alan
	var rows []map[string]any
	var err error
	switch kind {
	case "patch_compliance":
		cols = [][2]string{{"Cihaz", "hostname"}, {"Sistem", "os"}, {"Kritik eksik", "missing_critical"}, {"Yüksek eksik", "missing_high"}, {"Toplam eksik", "missing_count"}, {"Uyumlu", "ok"}, {"Son tarama", "scanned_at"}}
		rows, err = p.IntoAll[map[string]any](ctx, q, "SELECT d.hostname,d.os_type||' '||d.os_version AS os,f.missing_critical,f.missing_high,f.missing_count,CASE WHEN f.scanned_at IS NOT NULL THEN f.missing_critical=0 AND f.missing_high=0 END AS ok,f.scanned_at "+dev)
	case "inventory":
		cols = [][2]string{{"Cihaz", "hostname"}, {"Seri no", "serial_number"}, {"Sistem", "os"}, {"Durum", "status"}, {"Kullanıcı", "primary_user"}, {"Politika", "compliance_state"}, {"Son görülme", "last_seen_at"}, {"Deneyim puanı", "dex_score"}}
		rows, err = p.IntoAll[map[string]any](ctx, q, "SELECT d.hostname,d.serial_number,d.os_type||' '||d.os_version AS os,d.status,f.primary_user,f.compliance_state,f.last_seen_at,f.dex_score "+dev)
	case "sla":
		cols = [][2]string{{"Talep", "ticket_no"}, {"Konu", "title"}, {"Öncelik", "priority"}, {"Durum", "status"}, {"Açılış", "created_at"}, {"Son tarih", "due_at"}, {"Çözüm", "resolved_at"}, {"Süresinde", "met"}}
		rows, err = p.IntoAll[map[string]any](ctx, q, "SELECT ticket_no,title,priority,status,created_at,due_at,resolved_at,CASE WHEN due_at IS NOT NULL THEN coalesce(resolved_at,now())<=due_at END AS met FROM ticket_facts WHERE created_at>now()-interval '35 days' ORDER BY created_at")
	case "license":
		cols = [][2]string{{"Ürün", "product"}, {"Kurulu", "used_seats"}, {"Satın alınan", "total_seats"}, {"Uygun", "compliant"}, {"Bitiş", "expiry_date"}}
		err = s.Call(ctx, "asset", "GET", "/internal/v1/licenses", nil, &rows)
	case "vulnerability":
		cols = [][2]string{{"CVE", "cve_id"}, {"Başlık", "title"}, {"Önem", "severity"}, {"CVSS", "cvss"}, {"Cihaz", "hostname"}, {"Sürüm", "found_version"}, {"Bulunma", "found_at"}}
		err = s.Call(ctx, "vulnerability", "GET", "/internal/v1/open", nil, &rows)
	}
	if err != nil {
		return "", "", err
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	if s.Cfg["LMS_LANG"] != "en" {
		w.Comma = ';' // Türkçe Excel ayırıcısı
	}
	h := make([]string, len(cols))
	for i, c := range cols {
		h[i] = s.Cfg.Tr(c[0])
	}
	_ = w.Write(h)
	for _, r := range rows {
		for i, c := range cols {
			if h[i] = cell(r[c[1]]); h[i] == "Evet" || h[i] == "Hayır" {
				h[i] = s.Cfg.Tr(h[i])
			}
		}
		_ = w.Write(h)
	}
	w.Flush()
	run := p.NewID()
	if _, err := q.Exec(ctx, "INSERT INTO report_runs(id,definition_id,row_count,csv) VALUES($1,$2,$3,$4)", run, id, len(rows), b.String()); err != nil {
		return "", "", err
	}
	_, err = q.Exec(ctx, "UPDATE report_definitions SET last_run_at=now(), last_run_id=$2 WHERE id=$1", id, run)
	return run, b.String(), err
}
