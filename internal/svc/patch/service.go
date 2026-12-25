// Package patch: yama kataloğu, tarama, dalgalı dağıtım ve doğrulama.
package patch

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "patch", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	s3 *p.S3
}

func initService(ctx context.Context, a *p.App) error {
	s := &svc{App: a}
	var err error
	if s.s3, err = a.S3(); err != nil {
		return err
	}
	if err := s.s3.EnsureBucket(ctx); err != nil {
		return err
	}
	a.TrackDevices(func(ctx context.Context, q p.Querier, d p.DeviceRef) error {
		if d.Status != "retired" {
			return nil
		}
		_, err := q.Exec(ctx, "DELETE FROM device_patch_state WHERE device_id=$1", d.DeviceID)
		return err
	})
	a.On(p.TopicScanReceived, s.onScan)
	a.OnTaskUpdate(s.onTask)
	a.On(p.TopicVulnFound, s.remediate)
	s.routes()
	a.Every("waves", a.Cfg.Dur("WAVE_INTERVAL", 15*time.Second), s.advanceAll)
	a.Every("content", a.Cfg.Dur("CONTENT_INTERVAL", 20*time.Second), s.mirror)
	a.Every("feeds", a.Cfg.Dur("FEED_INTERVAL", 24*time.Hour), s.syncFeeds)
	return nil
}

// Patch, katalog kaydının giriş biçimidir (JSON feed ve elle ekleme).
type Patch struct {
	VendorID   string          `json:"vendor_id"`
	Title      string          `json:"title"`
	Severity   string          `json:"severity"`
	CVSS       float64         `json:"cvss_score"`
	OS         string          `json:"os_type"`
	AffectedOS string          `json:"affected_os"`
	CVEs       []string        `json:"cves"`
	Exploited  bool            `json:"exploited"`
	Supersedes []string        `json:"supersedes"`
	Released   string          `json:"release_date"`
	Detection  json.RawMessage `json:"detection"`
	Install    json.RawMessage `json:"install"`
	URL        string          `json:"download_url"`
	SHA256     string          `json:"sha256"`
}

// Detection, agent'ın yamanın eksik olup olmadığına nasıl karar vereceğidir.
type Detection struct {
	Type         string `json:"type"` // kb | dpkg | rpm | app | macos
	Name         string `json:"name"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

func severityOf(cvss float64) string {
	switch {
	case cvss >= 9:
		return "critical"
	case cvss >= 7:
		return "high"
	case cvss >= 4:
		return "medium"
	}
	return "low"
}

func (x *Patch) check() error {
	if x.VendorID == "" || x.Title == "" {
		return p.Invalid("vendor_id", "kimlik ve başlık zorunlu")
	}
	if x.Severity == "" {
		x.Severity = severityOf(x.CVSS)
	}
	var d Detection
	if json.Unmarshal(x.Detection, &d) != nil || d.Name == "" {
		return p.Invalid("detection", "type ve name içermeli")
	}
	switch d.Type {
	case "kb":
	case "dpkg", "rpm", "app", "macos":
		if d.FixedVersion == "" {
			return p.Invalid("detection.fixed_version", "zorunlu")
		}
	default:
		return p.Invalid("detection.type", "kb, dpkg, rpm, app ya da macos olmalı")
	}
	if len(x.Install) == 0 {
		x.Install = json.RawMessage("{}")
	}
	if x.URL != "" && (!strings.HasPrefix(x.URL, "https://") || !p.IsSHA256(x.SHA256)) {
		return p.Invalid("download_url", "https adresi ve sha256 birlikte verilmeli") // bütünlüğü bilinmeyen içerik alınmaz
	}
	return nil
}

func (s *svc) upsert(ctx context.Context, q p.Querier, x Patch, source string) (json.RawMessage, error) {
	if err := x.check(); err != nil {
		return nil, err
	}
	state := "none"
	if x.URL != "" {
		state = "pending"
	}
	nn := func(v []string) []string {
		if v == nil {
			return []string{}
		}
		return v
	}
	return p.One(ctx, q, `INSERT INTO patch_catalog(id,vendor_id,title,severity,cvss_score,os_type,affected_os,cves,exploited,supersedes,release_date,detection,install,source_url,content_hash,content_state,source)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,nullif($11,'')::date,$12::jsonb,$13::jsonb,nullif($14,''),nullif($15,''),$16,$17) ON CONFLICT (vendor_id,os_type,affected_os) DO UPDATE SET title=excluded.title, severity=excluded.severity, cvss_score=excluded.cvss_score,
		cves=excluded.cves, exploited=patch_catalog.exploited OR excluded.exploited, supersedes=excluded.supersedes, release_date=excluded.release_date, detection=excluded.detection, install=excluded.install, source_url=excluded.source_url,
		content_state=CASE WHEN patch_catalog.content_hash IS NOT DISTINCT FROM excluded.content_hash THEN patch_catalog.content_state ELSE excluded.content_state END, content_hash=excluded.content_hash,
		updated_at=CASE WHEN (patch_catalog.detection,patch_catalog.content_hash,patch_catalog.severity) IS DISTINCT FROM (excluded.detection,excluded.content_hash,excluded.severity) THEN now() ELSE patch_catalog.updated_at END RETURNING *`,
		p.NewID(), x.VendorID, x.Title, x.Severity, x.CVSS, x.OS, x.AffectedOS, nn(x.CVEs), x.Exploited, nn(x.Supersedes), x.Released, string(x.Detection), string(x.Install), x.URL, x.SHA256, state, source)
}

const scoped = `EXISTS (SELECT 1 FROM device_refs d WHERE d.device_id=st.device_id AND d.status<>'retired'`

func (s *svc) routes() {
	s.Read("GET /api/v1/patches", "patch.read", func(c *p.Ctx) (any, error) {
		all, sites, groups := c.P.Scopes(c.Perm)
		q := c.Query(`SELECT * FROM (SELECT c.*, (SELECT count(*) FROM device_patch_state st WHERE st.patch_id=c.id AND st.state IN ('missing','failed') AND `+scoped+` AND ($1 OR d.site_id=ANY($2::uuid[]) OR d.group_ids && $3::uuid[]))) AS missing_count,
			(SELECT count(*) FROM device_patch_state st WHERE st.patch_id=c.id AND st.state IN ('installed','pending_reboot') AND `+scoped+` AND ($1 OR d.site_id=ANY($2::uuid[]) OR d.group_ids && $3::uuid[]))) AS installed_count FROM patch_catalog c) x WHERE true`, all, sites, groups)
		if c.Q("missing") == "true" {
			q.And("missing_count>0")
		}
		return q.Eq("severity", "severity").Eq("os", "os_type").Search("search", "vendor_id", "title").Page()
	})
	s.Write("POST /api/v1/patches", "patch.deploy", "patch.catalog.add", func(c *p.Ctx) (any, error) {
		var in Patch
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		c.Target("patch", in.VendorID, in)
		c.Status(201)
		b, err := s.upsert(c, c.DB(), in, "manual")
		if err != nil {
			return nil, err
		}
		return b, c.Emit(p.TopicPatchCatalog, in.VendorID, map[string]string{"os_type": in.OS})
	})
	s.Read("GET /api/v1/patch-state", "patch.read", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT st.*, c.vendor_id, c.title, c.severity, c.cvss_score, d.hostname FROM device_patch_state st JOIN patch_catalog c ON c.id=st.patch_id JOIN device_refs d ON d.device_id=st.device_id WHERE true`).
			Eq("device_id", "st.device_id").Eq("patch_id", "st.patch_id").Eq("state", "st.state").Scope("d.site_id", "d.group_ids").Page()
	})
	s.Read("GET /api/v1/patch-feeds", "patch.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM patch_feeds WHERE true").Page() })
	s.Write("POST /api/v1/patch-feeds", "patch.deploy", "patch.feed.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name    string          `json:"name"`
			Type    string          `json:"type"`
			URL     string          `json:"url"`
			OS      string          `json:"os_type"`
			Options json.RawMessage `json:"options"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(in.URL, "https://") && !s.Cfg.Bool("ALLOW_HTTP_FEEDS", false) {
			return nil, p.Invalid("url", "https:// adresi olmalı")
		}
		if len(in.Options) == 0 {
			in.Options = json.RawMessage("{}")
		}
		id := p.NewID()
		c.Target("patch_feed", id, in)
		c.Status(201)
		return c.One("INSERT INTO patch_feeds(id,name,type,url,os_type,options) VALUES($1,$2,$3,$4,$5,$6::jsonb) RETURNING *", id, in.Name, in.Type, in.URL, in.OS, string(in.Options))
	})
	s.Write("POST /api/v1/patch-feeds/{id}/sync", "patch.deploy", "patch.feed.sync", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("patch_feed", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if err := s.syncFeed(c, id); err != nil {
			return nil, p.Unavailable("Katalog alınamadı: " + err.Error())
		}
		return p.One(c, s.DB, "SELECT * FROM patch_feeds WHERE id=$1", id)
	})
	s.Internal("GET /internal/v1/catalog", func(c *p.Ctx) (any, error) {
		return c.One(`SELECT encode(sha256(convert_to(count(*)||'|'||coalesce(max(updated_at),'epoch')::text,'UTF8')),'hex') AS version,
			coalesce(jsonb_agg(jsonb_build_object('id',id,'vendor_id',vendor_id,'affected_os',affected_os,'detection',detection,'supersedes',supersedes)),'[]') AS patches FROM patch_catalog WHERE os_type=$1`, c.Q("os"))
	})

	s.Read("GET /api/v1/patch-scans", "patch.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM scan_jobs WHERE true").Page() })
	s.Write("POST /api/v1/patch-scans", "patch.scan", "patch.scan.start", func(c *p.Ctx) (any, error) {
		var in struct {
			Target p.Target `json:"target"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		ds, err := c.Resolve(in.Target)
		if err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("patch_scan", id, map[string]any{"target": in.Target, "devices": len(ds)})
		dl := time.Now().Add(7 * 24 * time.Hour)
		for _, d := range ds {
			if _, err := s.RequestTask(c, c.DB(), p.TaskRequest{DeviceID: d.DeviceID, Type: "patch.scan", Payload: map[string]string{"scan_id": id}, SourceRef: "scan:" + id, Deadline: &dl}); err != nil {
				return nil, err
			}
		}
		c.Status(202)
		return c.One("INSERT INTO scan_jobs(id,scope_json,target_count,initiated_by) VALUES($1,$2,$3,$4) RETURNING *", id, in.Target, len(ds), c.P.Email)
	})

	s.Read("GET /api/v1/patch-deployments", "patch.read", func(c *p.Ctx) (any, error) {
		return c.Query(depSQL+depScope(c)).Eq("status", "x.status").Page()
	})
	s.Read("GET /api/v1/patch-deployments/{id}", "patch.read", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.One(`SELECT y.*, (SELECT jsonb_agg(jsonb_build_object('id',c.id,'vendor_id',c.vendor_id,'title',c.title,'severity',c.severity,'content_state',c.content_state) ORDER BY c.cvss_score DESC) FROM deployment_patches dp JOIN patch_catalog c ON c.id=dp.patch_id WHERE dp.deployment_id=y.id) AS patches FROM (`+depSQL+depScope(c)+`) y WHERE y.id=$1`, id)
	})
	s.Read("GET /api/v1/patch-deployments/{id}/targets", "patch.read", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.Query("SELECT t.id,t.device_id,d.hostname,t.wave_no,t.state,t.attempts,t.last_error,t.updated_at FROM deployment_targets t JOIN device_refs d ON d.device_id=t.device_id WHERE t.deployment_id=$1", id).Eq("state", "t.state").Scope("d.site_id", "d.group_ids").Page()
	})
	s.Write("POST /api/v1/patch-deployments", "patch.deploy", "patch.deployment.create", s.create)
	s.Write("POST /api/v1/patch-deployments/{id}/{action}", "patch.deploy", "patch.deployment.control", s.control)
}

const depSQL = `SELECT x.* FROM (SELECT d.*, w.wave_stats, w.total, w.succeeded, w.failed FROM deployments d CROSS JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('wave_no',s.wave_no,'percent',s.percent,'soak_minutes',s.soak_minutes,'started_at',s.started_at,'finished_at',s.finished_at,'total',s.total,'succeeded',s.ok,'failed',s.bad) ORDER BY s.wave_no) AS wave_stats, sum(total) AS total, sum(ok) AS succeeded, sum(bad) AS failed
	FROM (SELECT w.*, count(t.id) AS total, count(t.id) FILTER (WHERE t.state='done') AS ok, count(t.id) FILTER (WHERE t.state IN ('failed','expired')) AS bad FROM deployment_waves w LEFT JOIN deployment_targets t ON t.deployment_id=w.deployment_id AND t.wave_no=w.wave_no WHERE w.deployment_id=d.id GROUP BY w.deployment_id,w.wave_no) s) w) x WHERE true`

// depScope, şube yöneticisine yalnızca kendi cihazlarını içeren dağıtımları gösterir.
func depScope(c *p.Ctx) string {
	all, sites, groups := c.P.Scopes(c.Perm)
	if all {
		return ""
	}
	lit := func(v []string) string { // kapsam kimlikleri imzalı token'dan gelir; yine de biçimi doğrulanır
		out := []string{}
		for _, x := range v {
			if p.IsUUID(x) {
				out = append(out, x)
			}
		}
		return "'{" + strings.Join(out, ",") + "}'::uuid[]"
	}
	return " AND EXISTS (SELECT 1 FROM deployment_targets t JOIN device_refs r ON r.device_id=t.device_id WHERE t.deployment_id=x.id AND (r.site_id=ANY(" + lit(sites) + ") OR r.group_ids && " + lit(groups) + "))"
}

type wave struct {
	Percent float64 `json:"percent"`
	Soak    *int    `json:"soak_minutes"`
}

func (s *svc) create(c *p.Ctx) (any, error) {
	in := struct {
		Name     string   `json:"name"`
		PatchIDs []string `json:"patch_ids"`
		Target   p.Target `json:"target"`
		Waves    []wave   `json:"waves"`
		MaxFail  float64  `json:"max_failure_percent"`
		MinDone  float64  `json:"min_completion_percent"`
		Window   p.Window `json:"maintenance_window"`
		Reboot   string   `json:"reboot_policy"`
	}{MaxFail: 10, MinDone: 90, Reboot: "window"}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Name) == "" {
		return nil, p.Invalid("name", "zorunlu")
	}
	if len(in.PatchIDs) == 0 {
		return nil, p.Invalid("patch_ids", "en az bir yama seçin")
	}
	if err := in.Window.Validate(); err != nil {
		return nil, err
	}
	if in.MaxFail < 0 || in.MaxFail > 100 || in.MinDone <= 0 || in.MinDone > 100 {
		return nil, p.Invalid("max_failure_percent", "0 ile 100 arasında olmalı")
	}
	pats, err := p.IntoAll[struct {
		ID    string  `json:"id"`
		OS    string  `json:"os_type"`
		CVSS  float64 `json:"cvss_score"`
		Expl  bool    `json:"exploited"`
		State string  `json:"content_state"`
	}](c, c.DB(), "SELECT id,os_type,cvss_score,exploited,content_state FROM patch_catalog WHERE id=ANY($1::uuid[])", in.PatchIDs)
	if err != nil {
		return nil, err
	}
	if len(pats) != len(in.PatchIDs) {
		return nil, p.Invalid("patch_ids", "katalogda olmayan yama var")
	}
	urgent, oses := false, map[string]bool{}
	for _, x := range pats {
		if x.State == "failed" {
			return nil, p.Conflict("Seçili yamalardan birinin içeriği indirilemedi")
		}
		urgent = urgent || x.CVSS >= 9 || x.Expl
		oses[x.OS] = true
	}
	soak := 24 * 60 // kritik ya da istismar edilen açıkta dalgalar hızlanır
	if urgent {
		soak = 4 * 60
	}
	if len(in.Waves) == 0 {
		in.Waves = []wave{{5, nil}, {25, nil}, {100, nil}}
	}
	prev := 0.0
	for i := range in.Waves {
		w := &in.Waves[i]
		if w.Percent <= prev || w.Percent > 100 {
			return nil, p.Invalid("waves", "yüzdeler artan sırada ve en fazla 100 olmalı")
		}
		prev = w.Percent
		if w.Soak == nil {
			w.Soak = &soak
		}
		if *w.Soak < 0 {
			return nil, p.Invalid("waves.soak_minutes", "negatif olamaz")
		}
	}
	if prev != 100 {
		return nil, p.Invalid("waves", "son dalga %100 olmalı")
	}
	ds, err := c.Resolve(in.Target)
	if err != nil {
		return nil, err
	}
	installed, err := p.IntoAll[struct {
		D string `json:"d"`
		N int    `json:"n"`
	}](c, c.DB(), "SELECT device_id AS d, count(*) AS n FROM device_patch_state WHERE patch_id=ANY($1::uuid[]) AND state='installed' GROUP BY 1", in.PatchIDs)
	if err != nil {
		return nil, err
	}
	have := map[string]int{}
	for _, x := range installed {
		have[x.D] = x.N
	}
	perOS := map[string]int{}
	for _, x := range pats {
		perOS[x.OS]++
	}
	id := p.NewID()
	type tgt struct{ id, key string }
	var ts []tgt
	for _, d := range ds {
		if oses[d.OSType] && have[d.DeviceID] < perOS[d.OSType] {
			h := sha256.Sum256([]byte(id + d.DeviceID)) // pilot grubu her dağıtımda farklı ve tekrarlanabilir seçilir
			ts = append(ts, tgt{d.DeviceID, hex.EncodeToString(h[:])})
		}
	}
	if len(ts) == 0 {
		return nil, p.Invalid("target", "seçili yamaya ihtiyacı olan cihaz yok")
	}
	c.Target("patch_deployment", id, map[string]any{"name": in.Name, "patches": in.PatchIDs, "devices": len(ts), "waves": in.Waves, "target": in.Target})
	if _, err := c.Exec("INSERT INTO deployments(id,name,max_failure_percent,min_completion_percent,maintenance_window,reboot_policy,created_by) VALUES($1,$2,$3,$4,$5,$6,$7)", id, in.Name, in.MaxFail, in.MinDone, in.Window, in.Reboot, c.P.Email); err != nil {
		return nil, err
	}
	if _, err := c.Exec("INSERT INTO deployment_patches SELECT $1, unnest($2::uuid[])", id, in.PatchIDs); err != nil {
		return nil, err
	}
	sortBy(ts, func(a, b tgt) bool { return a.key < b.key })
	from := 0
	for i, w := range in.Waves {
		to := min(len(ts), int(math.Ceil(float64(len(ts))*w.Percent/100)))
		if _, err := c.Exec("INSERT INTO deployment_waves VALUES($1,$2,$3,$4)", id, i+1, w.Percent, *w.Soak); err != nil {
			return nil, err
		}
		ids, devs := []string{}, []string{}
		for _, t := range ts[from:to] {
			ids, devs = append(ids, p.NewID()), append(devs, t.id)
		}
		if _, err := c.Exec("INSERT INTO deployment_targets(id,deployment_id,device_id,wave_no) SELECT u.i,$1,u.d,$2 FROM unnest($3::uuid[],$4::uuid[]) AS u(i,d)", id, i+1, ids, devs); err != nil {
			return nil, err
		}
		from = to
	}
	if err := s.advance(c, c.DB(), id); err != nil {
		return nil, err
	}
	c.Status(201)
	return c.One(depSQL+" AND x.id=$1", id)
}

func sortBy[T any](v []T, less func(a, b T) bool) {
	for i := 1; i < len(v); i++ { // küçük girdide yeterli; büyükte ikili ekleme
		lo, hi, x := 0, i, v[i]
		for lo < hi {
			if m := (lo + hi) / 2; less(x, v[m]) {
				hi = m
			} else {
				lo = m + 1
			}
		}
		copy(v[lo+1:i+1], v[lo:i])
		v[lo] = x
	}
}

func (s *svc) control(c *p.Ctx) (any, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	act := c.R.PathValue("action")
	c.Target("patch_deployment", id, map[string]string{"action": act})
	var st string
	if err := c.DB().QueryRow(c, "SELECT status FROM deployments WHERE id=$1 FOR UPDATE", id).Scan(&st); err != nil {
		return nil, err
	}
	// Kapsam: dağıtımın tüm hedefleri yöneticinin yetkisinde olmalı.
	if all, sites, groups := c.P.Scopes(c.Perm); !all {
		var out int
		if err := c.DB().QueryRow(c, "SELECT count(*) FROM deployment_targets t JOIN device_refs d ON d.device_id=t.device_id WHERE t.deployment_id=$1 AND NOT (coalesce(d.site_id=ANY($2::uuid[]),false) OR d.group_ids && $3::uuid[])", id, sites, groups).Scan(&out); err != nil {
			return nil, err
		}
		if out > 0 {
			return nil, p.Forbidden("Dağıtım, yetki kapsamınızın dışındaki cihazları içeriyor")
		}
	}
	from := map[string][]string{"pause": {"running"}, "resume": {"paused"}, "cancel": {"running", "paused"}, "retry": {"running", "paused", "completed"}, "rollback": {"running", "paused", "completed"}}[act]
	ok := false
	for _, x := range from {
		ok = ok || x == st
	}
	if from == nil {
		return nil, p.NotFound("İşlem")
	}
	if !ok {
		return nil, p.Conflict("Dağıtımın şu anki durumunda bu işlem yapılamaz")
	}
	switch act {
	case "pause":
		_, err = c.Exec("UPDATE deployments SET status='paused', pause_reason=$2, updated_at=now() WHERE id=$1", id, c.P.Email+s.Cfg.Tr(" duraklattı"))
	case "resume": // yönetici hatayı görüp sürdürdüyse aynı dalga tekrar durdurulmaz
		_, err = c.Exec("UPDATE deployments d SET status='running', pause_reason='', max_failure_percent=greatest(max_failure_percent, (SELECT ceil(100.0*count(*) FILTER (WHERE state='failed')/greatest(count(*),1)) FROM deployment_targets WHERE deployment_id=d.id AND wave_no=d.current_wave)), updated_at=now() WHERE id=$1", id)
	case "retry":
		if _, err = c.Exec("UPDATE deployment_targets SET state='pending', attempts=0, last_error='', updated_at=now() WHERE deployment_id=$1 AND state IN ('failed','expired')", id); err == nil {
			_, err = c.Exec("UPDATE deployment_waves SET finished_at=NULL WHERE deployment_id=$1", id)
		}
		if err == nil {
			_, err = c.Exec("UPDATE deployments SET status='running', pause_reason='', completed_at=NULL, updated_at=now() WHERE id=$1", id)
		}
	case "cancel", "rollback":
		var ids []string
		if err = c.DB().QueryRow(c, "SELECT coalesce(array_agg(tt.task_id::text),'{}') FROM target_tasks tt JOIN deployment_targets t ON t.id=tt.target_id WHERE t.deployment_id=$1 AND tt.state='pending'", id).Scan(&ids); err != nil {
			return nil, err
		}
		if len(ids) > 0 {
			if err = c.Emit(p.TopicTaskCancelled, id, map[string]any{"task_ids": ids}); err != nil {
				return nil, err
			}
		}
		if _, err = c.Exec("UPDATE deployment_targets SET state='cancelled', updated_at=now() WHERE deployment_id=$1 AND state='pending'", id); err != nil {
			return nil, err
		}
		next := "cancelled"
		if act == "rollback" {
			next = "rolled_back"
			err = s.rollback(c, id)
		}
		if err == nil {
			_, err = c.Exec("UPDATE deployments SET status=$2, updated_at=now() WHERE id=$1", id, next)
		}
	}
	if err != nil {
		return nil, err
	}
	if act == "resume" || act == "retry" {
		if err := s.advance(c, c.DB(), id); err != nil {
			return nil, err
		}
	} else if err := s.emitDeployment(c, c.DB(), id); err != nil {
		return nil, err
	}
	return c.One(depSQL+" AND x.id=$1", id)
}

func (s *svc) rollback(c *p.Ctx, id string) error {
	rows, err := p.IntoAll[struct {
		Device    string          `json:"device_id"`
		Vendor    string          `json:"vendor_id"`
		Detection json.RawMessage `json:"detection"`
		Install   json.RawMessage `json:"install"`
	}](c, c.DB(), "SELECT t.device_id,c.vendor_id,c.detection,c.install FROM deployment_targets t JOIN target_tasks tt ON tt.target_id=t.id AND tt.state='done' JOIN patch_catalog c ON c.id=tt.patch_id WHERE t.deployment_id=$1", id)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := s.RequestTask(c, c.DB(), p.TaskRequest{DeviceID: r.Device, Type: "patch.uninstall", Payload: map[string]any{"vendor_id": r.Vendor, "detection": r.Detection, "install": r.Install}, SourceRef: "rollback:" + id}); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) emitDeployment(ctx context.Context, q p.Querier, id string) error {
	b, err := p.One(ctx, q, "SELECT x.id AS deployment_id,x.name,x.status,x.pause_reason,x.current_wave,x.total,x.succeeded,x.failed,'high' AS severity FROM ("+depSQL+") x WHERE x.id=$1", id)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, p.TopicPatchDeployment, id, b)
}

func (s *svc) advanceAll(ctx context.Context) error {
	ids, err := p.IntoAll[struct{ ID string }](ctx, s.DB, "SELECT id FROM deployments WHERE status='running'")
	if err != nil {
		return err
	}
	for _, x := range ids {
		if err := s.Tx(ctx, func(tx pgx.Tx) error { return s.advance(ctx, tx, x.ID) }); err != nil {
			s.Log.ErrorContext(ctx, "dağıtım ilerletilemedi", "deployment", x.ID, "err", err)
		}
	}
	return nil
}

// advance, dağıtım durum makinesidir: hata sınırını denetler, bekleme süresi dolunca
// sonraki dalgayı açar ve etkin dalgadaki bekleyen cihazlara görev gönderir.
func (s *svc) advance(ctx context.Context, q p.Querier, id string) error {
	var d struct {
		Status  string  `json:"status"`
		Wave    int     `json:"current_wave"`
		MaxFail float64 `json:"max_failure_percent"`
		MinDone float64 `json:"min_completion_percent"`
	}
	if err := p.Into(ctx, q, &d, "SELECT status,current_wave,max_failure_percent,min_completion_percent FROM deployments WHERE id=$1 FOR UPDATE", id); err != nil || d.Status != "running" {
		return err
	}
	var notReady int
	if err := q.QueryRow(ctx, "SELECT count(*) FROM deployment_patches dp JOIN patch_catalog c ON c.id=dp.patch_id WHERE dp.deployment_id=$1 AND c.content_state IN ('pending','failed')", id).Scan(&notReady); err != nil || notReady > 0 {
		return err // içerik önce merkeze iner, sonra dağıtılır
	}
	for {
		if d.Wave > 0 {
			var total, failed, done int
			var finished *time.Time
			var soak, waves int
			if err := q.QueryRow(ctx, `SELECT count(t.id), count(t.id) FILTER (WHERE t.state='failed'), count(t.id) FILTER (WHERE t.state IN ('done','failed','expired','cancelled')), w.finished_at, w.soak_minutes, (SELECT max(wave_no) FROM deployment_waves WHERE deployment_id=$1)
				FROM deployment_waves w LEFT JOIN deployment_targets t ON t.deployment_id=w.deployment_id AND t.wave_no=w.wave_no WHERE w.deployment_id=$1 AND w.wave_no=$2 GROUP BY w.finished_at,w.soak_minutes`, id, d.Wave).Scan(&total, &failed, &done, &finished, &soak, &waves); err != nil {
				return err
			}
			if total > 0 && float64(failed)*100/float64(total) > d.MaxFail {
				if _, err := q.Exec(ctx, "UPDATE deployments SET status='paused', pause_reason=$2, updated_at=now() WHERE id=$1", id, fmt.Sprintf(s.Cfg.Tr("%d. dalgada hata oranı %%%.0f, sınır %%%.0f"), d.Wave, float64(failed)*100/float64(total), d.MaxFail)); err != nil {
					return err
				}
				return s.emitDeployment(ctx, q, id)
			}
			last := d.Wave == waves
			enough := total == 0 || float64(done)*100/float64(total) >= d.MinDone
			if last {
				enough = done == total
			}
			if !enough {
				return s.dispatch(ctx, q, id)
			}
			if finished == nil {
				now := time.Now()
				finished = &now
				if _, err := q.Exec(ctx, "UPDATE deployment_waves SET finished_at=now() WHERE deployment_id=$1 AND wave_no=$2", id, d.Wave); err != nil {
					return err
				}
			}
			if last {
				var open int
				if err := q.QueryRow(ctx, "SELECT count(*) FROM deployment_targets WHERE deployment_id=$1 AND state IN ('pending','running')", id).Scan(&open); err != nil {
					return err
				}
				if open > 0 {
					return s.dispatch(ctx, q, id)
				}
				if _, err := q.Exec(ctx, "UPDATE deployments SET status='completed', completed_at=now(), updated_at=now() WHERE id=$1", id); err != nil {
					return err
				}
				return s.emitDeployment(ctx, q, id)
			}
			if total > 0 && time.Since(*finished) < time.Duration(soak)*time.Minute {
				return s.dispatch(ctx, q, id)
			}
		}
		d.Wave++
		if _, err := q.Exec(ctx, "UPDATE deployments SET current_wave=$2, updated_at=now() WHERE id=$1", id, d.Wave); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, "UPDATE deployment_waves SET started_at=coalesce(started_at,now()) WHERE deployment_id=$1 AND wave_no=$2", id, d.Wave); err != nil {
			return err
		}
		if err := s.dispatch(ctx, q, id); err != nil {
			return err
		}
		if err := s.emitDeployment(ctx, q, id); err != nil {
			return err
		}
	}
}

// dispatch, etkin dalgalardaki bekleyen hedeflere görev açar.
func (s *svc) dispatch(ctx context.Context, q p.Querier, id string) error {
	rows, err := p.IntoAll[struct {
		Target   string `json:"id"`
		Device   string `json:"device_id"`
		Attempts int    `json:"attempts"`
	}](ctx, q, "UPDATE deployment_targets t SET state='running', attempts=attempts+1, updated_at=now() FROM deployments d WHERE d.id=$1 AND t.deployment_id=d.id AND t.wave_no<=d.current_wave AND t.state='pending' RETURNING t.id,t.device_id,t.attempts", id)
	if err != nil || len(rows) == 0 {
		return err
	}
	pats, err := p.IntoAll[struct {
		ID        string          `json:"id"`
		Vendor    string          `json:"vendor_id"`
		OS        string          `json:"os_type"`
		Hash      *string         `json:"content_hash"`
		State     string          `json:"content_state"`
		Detection json.RawMessage `json:"detection"`
		Install   json.RawMessage `json:"install"`
	}](ctx, q, "SELECT c.* FROM deployment_patches dp JOIN patch_catalog c ON c.id=dp.patch_id WHERE dp.deployment_id=$1 ORDER BY c.release_date NULLS LAST", id)
	if err != nil {
		return err
	}
	var dep struct {
		Window json.RawMessage `json:"maintenance_window"`
		Reboot string          `json:"reboot_policy"`
	}
	if err := p.Into(ctx, q, &dep, "SELECT maintenance_window,reboot_policy FROM deployments WHERE id=$1", id); err != nil {
		return err
	}
	dl := time.Now().Add(s.Cfg.Dur("PATCH_DEADLINE", 7*24*time.Hour))
	for _, t := range rows {
		var os string
		if err := q.QueryRow(ctx, "SELECT os_type FROM device_refs WHERE device_id=$1", t.Device).Scan(&os); err != nil {
			return err
		}
		var nb *time.Time
		if t.Attempts > 1 {
			x := time.Now().Add(s.Cfg.Dur("RETRY_BACKOFF", 30*time.Minute) * time.Duration(t.Attempts-1))
			nb = &x
		}
		n := 0
		for _, x := range pats {
			var inst bool
			if err := q.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM device_patch_state WHERE device_id=$1 AND patch_id=$2 AND state='installed')", t.Device, x.ID).Scan(&inst); err != nil {
				return err
			}
			if x.OS != os || inst {
				continue
			}
			pl := map[string]any{"patch_id": x.ID, "vendor_id": x.Vendor, "detection": x.Detection, "install": x.Install, "maintenance_window": dep.Window, "reboot_policy": dep.Reboot}
			if x.Hash != nil && x.State == "ready" {
				pl["content_hash"] = *x.Hash
			}
			tid, err := s.RequestTask(ctx, q, p.TaskRequest{DeviceID: t.Device, Type: "patch.install", Payload: pl, SourceRef: "target:" + t.Target, NotBefore: nb, Deadline: &dl})
			if err != nil {
				return err
			}
			if _, err := q.Exec(ctx, "INSERT INTO target_tasks(task_id,target_id,patch_id,attempt) VALUES($1,$2,$3,$4)", tid, t.Target, x.ID, t.Attempts); err != nil {
				return err
			}
			n++
		}
		if n == 0 {
			if _, err := q.Exec(ctx, "UPDATE deployment_targets SET state='done', updated_at=now() WHERE id=$1", t.Target); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *svc) onTask(ctx context.Context, q p.Querier, u p.TaskUpdate) error {
	if !u.Terminal() {
		return nil
	}
	kind, ref, _ := strings.Cut(u.SourceRef, ":")
	switch kind {
	case "scan":
		_, err := q.Exec(ctx, `UPDATE scan_jobs SET done_count=done_count+$2, failed_count=failed_count+$3, status=CASE WHEN done_count+failed_count+1>=target_count THEN 'completed' ELSE status END, finished_at=CASE WHEN done_count+failed_count+1>=target_count THEN now() END WHERE id=$1`, ref, b2i(u.State == "done"), b2i(u.State != "done"))
		return err
	case "target":
	default:
		return nil
	}
	var patch, dep string
	var attempts, taskAttempt int
	if err := q.QueryRow(ctx, "UPDATE target_tasks tt SET state=$2 FROM deployment_targets t WHERE t.id=tt.target_id AND tt.task_id=$1 RETURNING tt.patch_id,t.deployment_id,t.attempts,tt.attempt", u.TaskID, u.State).Scan(&patch, &dep, &attempts, &taskAttempt); err != nil {
		if err == pgx.ErrNoRows {
			return nil
		}
		return err
	}
	if u.State == "done" {
		var res struct {
			Reboot bool `json:"reboot_required"`
		}
		_ = json.Unmarshal(u.Result, &res)
		st := "installed"
		if res.Reboot {
			st = "pending_reboot"
		}
		if err := s.setState(ctx, q, u.DeviceID, patch, st); err != nil {
			return err
		}
	} else if u.State == "failed" {
		if err := s.setState(ctx, q, u.DeviceID, patch, "failed"); err != nil {
			return err
		}
	}
	if taskAttempt != attempts { // önceki denemeden geç gelen rapor
		return nil
	}
	var pending, failed, expired int
	if err := q.QueryRow(ctx, "SELECT count(*) FILTER (WHERE state='pending'), count(*) FILTER (WHERE state='failed'), count(*) FILTER (WHERE state IN ('expired','cancelled')) FROM target_tasks WHERE target_id=$1 AND attempt=$2", ref, attempts).Scan(&pending, &failed, &expired); err != nil || pending > 0 {
		return err
	}
	st := "done"
	switch {
	case failed > 0 && attempts < s.Cfg.Int("MAX_ATTEMPTS", 3):
		st = "pending"
	case failed > 0:
		st = "failed"
	case expired > 0:
		st = "expired"
	}
	if _, err := q.Exec(ctx, "UPDATE deployment_targets SET state=$2, last_error=CASE WHEN $3<>'' THEN $3 WHEN $2='done' THEN '' ELSE last_error END, updated_at=now() WHERE id=$1 AND state='running'", ref, st, u.Error); err != nil {
		return err
	}
	return s.advance(ctx, q, dep)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *svc) setState(ctx context.Context, q p.Querier, dev, patch, st string) error {
	if _, err := q.Exec(ctx, `INSERT INTO device_patch_state(id,device_id,patch_id,state,installed_at) VALUES($1,$2,$3,$4,CASE WHEN $4='installed' THEN now() END) ON CONFLICT (device_id,patch_id) DO UPDATE SET state=excluded.state, installed_at=coalesce(excluded.installed_at,device_patch_state.installed_at), detected_at=CASE WHEN device_patch_state.state<>excluded.state THEN now() ELSE device_patch_state.detected_at END`, p.NewID(), dev, patch, st); err != nil {
		return err
	}
	return s.emitSummary(ctx, q, dev)
}

// emitSummary, cihazın yama özetini raporlama ve zafiyet servislerine yayımlar.
func (s *svc) emitSummary(ctx context.Context, q p.Querier, dev string) error {
	b, err := p.One(ctx, q, `SELECT $1::uuid AS device_id, count(*) FILTER (WHERE st.state IN ('missing','failed')) AS missing_count, count(*) FILTER (WHERE st.state IN ('missing','failed') AND c.severity='critical') AS missing_critical, count(*) FILTER (WHERE st.state IN ('missing','failed') AND c.severity='high') AS missing_high,
		coalesce(jsonb_agg(DISTINCT jsonb_build_object('cve',x.cve,'title',c.title,'cvss',c.cvss_score,'exploited',c.exploited)) FILTER (WHERE st.state IN ('missing','failed') AND x.cve IS NOT NULL),'[]') AS missing_cves FROM device_patch_state st JOIN patch_catalog c ON c.id=st.patch_id LEFT JOIN LATERAL unnest(c.cves) x(cve) ON true WHERE st.device_id=$1`, dev)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, p.TopicScanCompleted, dev, b)
}

func (s *svc) onScan(ctx context.Context, q p.Querier, e *p.Event) error {
	var in struct {
		DeviceID string   `json:"device_id"`
		Catalog  string   `json:"catalog_version"`
		Missing  []string `json:"missing_patches"`
		Have     []string `json:"installed_patches"`
		Reboot   []string `json:"pending_reboot_patches"`
	}
	if err := e.Decode(&in); err != nil {
		return err
	}
	uu := func(v []string) []string {
		out := []string{}
		for _, x := range v {
			if p.IsUUID(x) {
				out = append(out, x)
			}
		}
		return out
	}
	in.Missing, in.Have, in.Reboot = uu(in.Missing), uu(in.Have), uu(in.Reboot)
	if _, err := q.Exec(ctx, "INSERT INTO device_scans VALUES($1,$2,$3) ON CONFLICT (device_id) DO UPDATE SET scanned_at=excluded.scanned_at, catalog_version=excluded.catalog_version", in.DeviceID, e.OccurredAt, in.Catalog); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "DELETE FROM device_patch_state WHERE device_id=$1 AND NOT patch_id=ANY($2::uuid[]||$3::uuid[]||$4::uuid[])", in.DeviceID, in.Missing, in.Have, in.Reboot); err != nil {
		return err
	}
	for st, ids := range map[string][]string{"missing": in.Missing, "installed": in.Have, "pending_reboot": in.Reboot} {
		if len(ids) == 0 {
			continue
		}
		nid := make([]string, len(ids))
		for i := range nid {
			nid[i] = p.NewID()
		}
		if _, err := q.Exec(ctx, `INSERT INTO device_patch_state(id,device_id,patch_id,state,installed_at) SELECT u.i,$1,c.id,$2,CASE WHEN $2='installed' THEN now() END FROM unnest($3::uuid[],$4::uuid[]) AS u(i,pid) JOIN patch_catalog c ON c.id=u.pid
			ON CONFLICT (device_id,patch_id) DO UPDATE SET state=excluded.state, installed_at=coalesce(device_patch_state.installed_at,excluded.installed_at), detected_at=CASE WHEN device_patch_state.state<>excluded.state THEN now() ELSE device_patch_state.detected_at END`, in.DeviceID, st, nid, ids); err != nil {
			return err
		}
	}
	return s.emitSummary(ctx, q, in.DeviceID)
}

// mirror, dağıtımda kullanılan yama içeriklerini üreticiden bir kez indirip depoya koyar.
func (s *svc) mirror(ctx context.Context) error {
	rows, err := p.IntoAll[struct {
		ID   string `json:"id"`
		URL  string `json:"source_url"`
		Hash string `json:"content_hash"`
	}](ctx, s.DB, "SELECT DISTINCT c.id,c.source_url,c.content_hash FROM patch_catalog c JOIN deployment_patches dp ON dp.patch_id=c.id JOIN deployments d ON d.id=dp.deployment_id WHERE c.content_state='pending' AND d.status='running'")
	if err != nil {
		return err
	}
	for _, x := range rows {
		st, msg := "ready", ""
		if err := s.fetch(ctx, x.URL, x.Hash); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			st, msg = "failed", err.Error()
			s.Log.ErrorContext(ctx, "yama içeriği alınamadı", "patch", x.ID, "err", err)
		}
		if err := s.Tx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "UPDATE patch_catalog SET content_state=$2, content_error=$3 WHERE id=$1", x.ID, st, msg); err != nil {
				return err
			}
			if st == "ready" {
				return nil
			}
			ds, err := p.IntoAll[struct{ ID string }](ctx, tx, "UPDATE deployments SET status='paused', pause_reason=$2 WHERE status='running' AND id IN (SELECT deployment_id FROM deployment_patches WHERE patch_id=$1) RETURNING id", x.ID, s.Cfg.Tr("Yama içeriği indirilemedi"))
			for _, d := range ds {
				if err == nil {
					err = s.emitDeployment(ctx, tx, d.ID)
				}
			}
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) fetch(ctx context.Context, u, want string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	r, err := (&http.Client{Transport: s.HTTP.Transport, Timeout: 2 * time.Hour}).Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("üretici %d döndürdü", r.StatusCode)
	}
	f, err := os.CreateTemp("", "patch-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r.Body)
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("SHA-256 uyuşmuyor")
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	return s.s3.Put(ctx, p.ContentKey(want), f, n, want)
}

// remediate, kritik zafiyet bulunan cihaza, katalogda düzeltmesi varsa hemen kurulum görevi açar.
func (s *svc) remediate(ctx context.Context, q p.Querier, e *p.Event) error {
	var v struct {
		DeviceID string `json:"device_id"`
		CVE      string `json:"cve_id"`
		Severity string `json:"severity"`
	}
	if err := e.Decode(&v); err != nil {
		return err
	}
	if v.Severity != "critical" || !s.Cfg.Bool("AUTO_REMEDIATE", true) {
		return nil
	}
	ps, err := p.IntoAll[struct {
		ID        string          `json:"id"`
		Vendor    string          `json:"vendor_id"`
		Hash      *string         `json:"content_hash"`
		State     string          `json:"content_state"`
		Detection json.RawMessage `json:"detection"`
		Install   json.RawMessage `json:"install"`
	}](ctx, q, `INSERT INTO remediations(device_id,patch_id,cve_id) SELECT $1,c.id,$2 FROM patch_catalog c JOIN device_patch_state st ON st.patch_id=c.id AND st.device_id=$1 AND st.state='missing' WHERE $2=ANY(c.cves) AND c.content_state IN ('none','ready')
		AND NOT EXISTS (SELECT 1 FROM target_tasks tt JOIN deployment_targets t ON t.id=tt.target_id WHERE t.device_id=$1 AND tt.patch_id=c.id AND tt.state='pending') ON CONFLICT DO NOTHING
		RETURNING patch_id AS id, (SELECT vendor_id FROM patch_catalog WHERE id=patch_id) AS vendor_id, (SELECT content_hash FROM patch_catalog WHERE id=patch_id) AS content_hash, (SELECT content_state FROM patch_catalog WHERE id=patch_id) AS content_state,
		(SELECT detection FROM patch_catalog WHERE id=patch_id) AS detection, (SELECT install FROM patch_catalog WHERE id=patch_id) AS install`, v.DeviceID, v.CVE)
	if err != nil {
		return err
	}
	dl := time.Now().Add(7 * 24 * time.Hour)
	for _, x := range ps {
		pl := map[string]any{"patch_id": x.ID, "vendor_id": x.Vendor, "detection": x.Detection, "install": x.Install, "maintenance_window": p.Window{Start: s.Cfg.Str("REMEDIATION_WINDOW_START", "20:00"), End: s.Cfg.Str("REMEDIATION_WINDOW_END", "06:00")}, "reboot_policy": "prompt"}
		if x.Hash != nil && x.State == "ready" {
			pl["content_hash"] = *x.Hash
		}
		if _, err := s.RequestTask(ctx, q, p.TaskRequest{DeviceID: v.DeviceID, Type: "patch.install", Payload: pl, SourceRef: "remediation:" + v.CVE, Deadline: &dl, Urgent: true}); err != nil {
			return err
		}
	}
	return nil
}
