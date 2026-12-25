// Package dex: dijital çalışan deneyimi ölçümleri ve günlük puan.
package dex

import (
	"context"
	"embed"
	"math"
	"time"

	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "dex", Migrations: migrations, Init: initService}

// Score, 100 üzerinden ceza puanlı günlük deneyim puanıdır.
func Score(bootMS, appMS float64, crashes, hangs int, cpu, mem float64) float64 {
	pen := func(v, good, bad, max float64) float64 { return max * math.Min(1, math.Max(0, (v-good)/(bad-good))) }
	s := 100 - pen(bootMS, 30_000, 120_000, 20) - pen(appMS, 2_000, 10_000, 15) - math.Min(30, float64(crashes)*6) - math.Min(20, float64(hangs)*2) - pen(cpu, 60, 95, 7) - pen(mem, 75, 97, 8)
	return math.Round(s*10) / 10
}

func initService(_ context.Context, a *p.App) error {
	a.TrackDevices(nil)
	a.On(p.TopicTelemetry, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var in struct {
			DeviceID string `json:"device_id"`
			Samples  []struct {
				Kind  string    `json:"kind"`
				At    time.Time `json:"at"`
				Boot  *float64  `json:"boot_ms"`
				App   *float64  `json:"app_launch_ms"`
				Crash int       `json:"crash_count"`
				Hang  int       `json:"hang_count"`
				CPU   *float64  `json:"cpu_percent"`
				Mem   *float64  `json:"memory_percent"`
			} `json:"samples"`
		}
		if err := e.Decode(&in); err != nil {
			return err
		}
		days := map[string]bool{}
		for _, s := range in.Samples {
			if s.Kind != "dex" {
				continue
			}
			if s.At.IsZero() || s.At.After(time.Now().Add(time.Hour)) {
				s.At = e.OccurredAt
			}
			if _, err := q.Exec(ctx, "INSERT INTO dex_samples VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING", p.NewID(), in.DeviceID, s.At, s.Boot, s.App, s.Crash, s.Hang, s.CPU, s.Mem); err != nil {
				return err
			}
			days[s.At.UTC().Format("2006-01-02")] = true
		}
		for d := range days {
			var boot, app, cpu, mem float64
			var cr, ha int
			if err := q.QueryRow(ctx, "SELECT coalesce(avg(boot_ms),0),coalesce(avg(app_launch_ms),0),sum(crash_count),sum(hang_count),coalesce(avg(cpu_percent),0),coalesce(avg(memory_percent),0) FROM dex_samples WHERE device_id=$1 AND captured_at>=$2::text::date AND captured_at<$2::text::date+1", in.DeviceID, d).Scan(&boot, &app, &cr, &ha, &cpu, &mem); err != nil {
				return err
			}
			sc := Score(boot, app, cr, ha, cpu, mem)
			if _, err := q.Exec(ctx, "INSERT INTO dex_scores_daily VALUES($1,$2,$3::text::date,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (device_id,day) DO UPDATE SET score=excluded.score, boot_ms=excluded.boot_ms, app_launch_ms=excluded.app_launch_ms, crash_count=excluded.crash_count, hang_count=excluded.hang_count, cpu_percent=excluded.cpu_percent, memory_percent=excluded.memory_percent",
				p.NewID(), in.DeviceID, d, sc, boot, app, cr, ha, cpu, mem); err != nil {
				return err
			}
			if err := p.Emit(ctx, q, p.TopicDexScore, in.DeviceID, map[string]any{"device_id": in.DeviceID, "day": d, "score": sc}); err != nil {
				return err
			}
		}
		return nil
	})
	a.Read("GET /api/v1/dex/scores", "dex.read", func(c *p.Ctx) (any, error) {
		if c.Q("device_id") != "" {
			return c.Query("SELECT s.*, d.hostname FROM dex_scores_daily s JOIN device_refs d ON d.device_id=s.device_id WHERE true").Eq("device_id", "s.device_id").Scope("d.site_id", "d.group_ids").Page()
		}
		// Liste, en düşük puandan başlar; bu yüzden cursor yerine sınırlı en kötüler listesi döner.
		all, sites, groups := c.P.Scopes(c.Perm)
		d, err := c.Many(`SELECT * FROM (SELECT DISTINCT ON (s.device_id) s.*, d.hostname FROM dex_scores_daily s JOIN device_refs d ON d.device_id=s.device_id WHERE d.status<>'retired' AND s.day>current_date-14 AND ($1 OR d.site_id=ANY($2::uuid[]) OR d.group_ids && $3::uuid[]) AND ($4='' OR d.hostname ILIKE '%'||$4||'%') ORDER BY s.device_id, s.day DESC) x ORDER BY score LIMIT 200`, all, sites, groups, c.Q("search"))
		return p.Page{Data: d}, err
	})
	a.Read("GET /api/v1/dex/surveys", "dex.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT s.id,s.question,s.public_token,s.is_active,s.created_at,(SELECT count(*) FROM survey_responses WHERE survey_id=s.id) AS responses,(SELECT round(avg(score),2) FROM survey_responses WHERE survey_id=s.id) AS average FROM surveys s WHERE true").Page()
	})
	a.Write("POST /api/v1/dex/surveys", "dex.manage", "dex.survey.create", func(c *p.Ctx) (any, error) {
		var in struct{ Question string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Question == "" {
			return nil, p.Invalid("question", "zorunlu")
		}
		id := p.NewID()
		c.Target("survey", id, in)
		c.Status(201)
		return c.One("INSERT INTO surveys(id,question,public_token) VALUES($1,$2,$3) RETURNING *", id, in.Question, p.RandomToken(16))
	})
	a.Public("GET /api/v1/dex/survey-responses", func(c *p.Ctx) (any, error) {
		return c.One("SELECT question FROM surveys WHERE public_token=$1 AND is_active", c.Q("token"))
	})
	a.Public("POST /api/v1/dex/survey-responses", func(c *p.Ctx) (any, error) { // yanıtlar anonimdir
		var in struct {
			Token   string `json:"token"`
			Score   int    `json:"score"`
			Comment string `json:"comment"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if len(in.Comment) > 2000 {
			return nil, p.Invalid("comment", "en fazla 2000 karakter")
		}
		n, err := c.Exec("INSERT INTO survey_responses(id,survey_id,score,comment) SELECT $1,id,$3,$4 FROM surveys WHERE public_token=$2 AND is_active", p.NewID(), in.Token, in.Score, in.Comment)
		if err == nil && n == 0 {
			err = p.NotFound("Anket")
		}
		c.Status(201)
		return map[string]bool{"ok": true}, err
	})
	a.Every("retention", 6*time.Hour, func(ctx context.Context) error { // ham ölçüm 30 gün, günlük puan kalıcı
		_, err := a.DB.Exec(ctx, "DELETE FROM dex_samples WHERE captured_at<now()-interval '30 days'")
		return err
	})
	return nil
}
