// Package monitoring: agentless izleme, alarm ve kök neden ilişkilendirme.
package monitoring

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/probe"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "monitoring", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	seal *p.Sealer
}

const nodeCols = "n.id,n.name,n.ip,n.type,n.check_type,n.port,n.parent_id,(SELECT name FROM monitored_nodes WHERE id=n.parent_id) AS parent_name,n.site_id,n.probe,n.poll_interval_sec,n.threshold_ms,n.state,n.latency_ms,n.last_error,n.last_check_at,n.created_at"

func initService(_ context.Context, a *p.App) error {
	s := &svc{App: a}
	var err error
	if s.seal, err = a.Sealer("monitoring"); err != nil {
		return err
	}
	a.Read("GET /api/v1/monitoring/nodes", "monitoring.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT "+nodeCols+" FROM monitored_nodes n WHERE n.deleted_at IS NULL").Eq("state", "n.state").Eq("site_id", "n.site_id").Search("search", "n.name", "n.ip").Scope("n.site_id", "").Page()
	})
	a.Write("POST /api/v1/monitoring/nodes", "monitoring.manage", "monitoring.node.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name      string  `json:"name"`
			IP        string  `json:"ip"`
			Type      string  `json:"type"`
			Check     string  `json:"check"`
			Port      int     `json:"port"`
			Path      string  `json:"path"`
			Community string  `json:"snmp_community"`
			Parent    *string `json:"parent_id"`
			Site      *string `json:"site_id"`
			Probe     string  `json:"probe"`
			Interval  int     `json:"poll_interval_sec"`
			Threshold int     `json:"threshold_ms"`
		}{Type: "server", Check: "icmp", Path: "/", Probe: "center", Interval: 60, Threshold: 500}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := s.scope(c, in.Site); err != nil {
			return nil, err
		}
		if in.Name == "" || in.IP == "" || strings.ContainsAny(in.IP, "/@? ") {
			return nil, p.Invalid("ip", "ad ve geçerli bir adres girin")
		}
		if in.Check == "tcp" && (in.Port < 1 || in.Port > 65535) {
			return nil, p.Invalid("port", "TCP kontrolü için 1 ile 65535 arasında olmalı")
		}
		if in.Probe == "site" && in.Site == nil {
			return nil, p.Invalid("site_id", "şubeden izleme için şube seçin")
		}
		id := p.NewID()
		var enc []byte
		if in.Community != "" {
			enc = s.seal.Seal([]byte(in.Community), id)
		}
		c.Target("monitored_node", id, map[string]any{"name": in.Name, "ip": in.IP, "check": in.Check})
		if _, err := c.Exec("INSERT INTO monitored_nodes(id,name,ip,type,check_type,port,path,snmp_community_encrypted,parent_id,site_id,probe,poll_interval_sec,threshold_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)", id, in.Name, in.IP, in.Type, in.Check, in.Port, in.Path, enc, in.Parent, in.Site, in.Probe, in.Interval, in.Threshold); err != nil {
			return nil, err
		}
		c.Status(201)
		return c.One("SELECT "+nodeCols+" FROM monitored_nodes n WHERE n.id=$1", id)
	})
	a.Write("DELETE /api/v1/monitoring/nodes/{id}", "monitoring.manage", "monitoring.node.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("monitored_node", id, nil)
		var site *string
		if err := c.DB().QueryRow(c, "UPDATE monitored_nodes SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING site_id::text", id).Scan(&site); err != nil {
			return nil, err
		}
		if err := s.scope(c, site); err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE monitored_nodes SET parent_id=NULL WHERE parent_id=$1", id); err != nil {
			return nil, err
		}
		_, err = c.Exec("UPDATE alarms SET state='cleared', cleared_at=now() WHERE node_id=$1 AND state<>'cleared'", id)
		return map[string]bool{"ok": true}, err
	})
	a.Read("GET /api/v1/monitoring/nodes/{id}/metrics", "monitoring.read", s.metrics)
	a.Read("GET /api/v1/monitoring/topology", "monitoring.read", func(c *p.Ctx) (any, error) {
		return c.One("SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'state',state,'parent_id',parent_id)),'[]') AS nodes FROM monitored_nodes WHERE deleted_at IS NULL")
	})
	a.Read("GET /api/v1/monitoring/alarms", "monitoring.read", func(c *p.Ctx) (any, error) {
		q := c.Query("SELECT a.*, n.name AS node_name, n.site_id, (SELECT count(*) FROM alarms s WHERE s.root_alarm_id=a.id AND s.state<>'cleared') AS suppressed_count FROM alarms a JOIN monitored_nodes n ON n.id=a.node_id WHERE true").Eq("state", "a.state").Eq("severity", "a.severity").Scope("n.site_id", "")
		if c.Q("root") == "true" {
			q.And("a.root_alarm_id IS NULL")
		}
		return q.Page()
	})
	a.Write("POST /api/v1/monitoring/alarms/{id}/ack", "monitoring.manage", "monitoring.alarm.ack", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("alarm", id, nil)
		var site *string
		if err := c.DB().QueryRow(c, "UPDATE alarms a SET state='acked', acked_by=$2 FROM monitored_nodes n WHERE n.id=a.node_id AND a.id=$1 AND a.state='active' RETURNING n.site_id::text", id, c.P.Email).Scan(&site); err != nil {
			return nil, err
		}
		return map[string]string{"state": "acked"}, s.scope(c, site)
	})
	a.Write("POST /api/v1/monitoring/discover", "monitoring.manage", "monitoring.discover", func(c *p.Ctx) (any, error) {
		var in struct {
			CIDR string  `json:"cidr"`
			Site *string `json:"site_id"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		pf, err := netip.ParsePrefix(in.CIDR)
		if err != nil || !pf.Addr().Is4() || pf.Bits() < 22 {
			return nil, p.Invalid("cidr", "en az /22 olan bir IPv4 aralığı girin")
		}
		if !pf.Addr().IsPrivate() {
			return nil, p.Invalid("cidr", "yalnızca kurum içi (özel) adres aralıkları taranabilir")
		}
		if err := s.scope(c, in.Site); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("discovery", id, in)
		c.Status(202)
		return c.One("INSERT INTO discovery_jobs(id,cidr,site_id) VALUES($1,$2,$3) RETURNING *", id, pf.Masked().String(), in.Site)
	})
	// Şube probe'u: dağıtım sunucusu kendi şubesinin kontrollerini alır ve sonuçlarını bildirir.
	a.Internal("GET /internal/v1/probes", func(c *p.Ctx) (any, error) {
		cs, err := s.lease(c, c.DB(), "probe='site' AND site_id='"+uuidOr0(c.Q("site_id"))+"'")
		return map[string]any{"checks": cs}, err
	})
	a.Internal("POST /internal/v1/probes", func(c *p.Ctx) (any, error) {
		var in struct {
			Site    string         `json:"site_id"`
			Results []probe.Result `json:"results"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		for _, r := range in.Results {
			var ok bool
			if err := c.DB().QueryRow(c, "SELECT EXISTS(SELECT 1 FROM monitored_nodes WHERE id=$1 AND site_id=$2 AND probe='site')", r.ID, in.Site).Scan(&ok); err != nil {
				return nil, err
			}
			if ok {
				if err := s.record(c, c.DB(), r); err != nil {
					return nil, err
				}
			}
		}
		return map[string]bool{"ok": true}, nil
	})
	a.Go(s.poll)
	a.Every("discovery", 5*time.Second, s.discover)
	return nil
}

func uuidOr0(s string) string {
	if p.IsUUID(s) {
		return s
	}
	return "00000000-0000-0000-0000-000000000000"
}

func (s *svc) scope(c *p.Ctx, site *string) error {
	if site == nil {
		return c.RequireGlobal()
	}
	return c.RequireScope(*site, nil)
}

// lease, sırası gelen kontrolleri kiralar; birden çok replica aynı node'u iki kez kontrol etmez.
func (s *svc) lease(ctx context.Context, q p.Querier, cond string) ([]probe.Check, error) {
	rows, err := q.Query(ctx, "UPDATE monitored_nodes SET next_check_at=now()+make_interval(secs=>poll_interval_sec) WHERE id IN (SELECT id FROM monitored_nodes WHERE deleted_at IS NULL AND next_check_at<=now() AND "+cond+" ORDER BY next_check_at LIMIT 200 FOR UPDATE SKIP LOCKED) RETURNING id::text,ip,check_type,port,path,snmp_community_encrypted")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []probe.Check{}
	for rows.Next() {
		var c probe.Check
		var enc []byte
		if err := rows.Scan(&c.ID, &c.Host, &c.Type, &c.Port, &c.Path, &enc); err != nil {
			return nil, err
		}
		if len(enc) > 0 {
			b, err := s.seal.Open(enc, c.ID)
			if err != nil {
				return nil, err
			}
			c.Community = string(b)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *svc) poll(ctx context.Context) {
	t := time.NewTicker(s.Cfg.Dur("POLL_TICK", time.Second))
	defer t.Stop()
	sem := make(chan struct{}, 128)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		cs, err := s.lease(ctx, s.DB, "probe='center'")
		if err != nil && ctx.Err() == nil {
			s.Log.ErrorContext(ctx, "izleme sırası alınamadı", "err", err)
		}
		for _, c := range cs {
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				r := probe.Run(ctx, c)
				if ctx.Err() != nil {
					return
				}
				if err := s.Tx(ctx, func(tx pgx.Tx) error { return s.record(ctx, tx, r) }); err != nil {
					s.Log.ErrorContext(ctx, "izleme sonucu yazılamadı", "node", c.ID, "err", err)
				}
			}()
		}
		if len(cs) == 200 {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// record, sonucu işler. Üst cihazı da yanıt vermeyen cihaz için ayrı bildirim üretilmez:
// alarmı kök alarmın altına bağlanır.
func (s *svc) record(ctx context.Context, q p.Querier, r probe.Result) error {
	var n struct {
		Name      string  `json:"name"`
		State     string  `json:"state"`
		Fails     int     `json:"fail_count"`
		Slow      int     `json:"slow_count"`
		After     int     `json:"fail_after"`
		Threshold float64 `json:"threshold_ms"`
		Site      string  `json:"site_id"`
	}
	var b []byte
	if err := q.QueryRow(ctx, "SELECT to_jsonb(n) FROM monitored_nodes n WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", r.ID).Scan(&b); err != nil {
		if err == pgx.ErrNoRows {
			return nil
		}
		return err
	}
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	st := n.State
	if r.OK {
		n.Fails = 0
		if r.LatencyMS > n.Threshold {
			n.Slow++
		} else {
			n.Slow = 0
		}
		if n.Slow >= n.After {
			st = "degraded"
		} else if n.Slow == 0 || st != "degraded" {
			st = "up"
		}
	} else {
		n.Fails, n.Slow = n.Fails+1, 0
		if n.Fails >= n.After {
			st = "down"
		}
	}
	if st == "down" && n.State != "down" {
		// Üst cihaz henüz "yanıt vermiyor" sayılmadı ama hata almaya başladıysa kararı bir tur ertele.
		var suspect bool
		if err := q.QueryRow(ctx, ancestors+"SELECT coalesce(bool_or(n.fail_count>0 AND n.state<>'down'),false) FROM up JOIN monitored_nodes n ON n.id=up.id WHERE up.depth>0", r.ID).Scan(&suspect); err != nil {
			return err
		}
		if suspect && n.Fails < n.After*3 {
			st = n.State
		}
	}
	var lat *float64
	if r.OK {
		lat = &r.LatencyMS
	}
	if _, err := q.Exec(ctx, "UPDATE monitored_nodes SET state=$2, fail_count=$3, slow_count=$4, latency_ms=$5, last_error=$6, last_check_at=now() WHERE id=$1", r.ID, st, n.Fails, n.Slow, lat, r.Error); err != nil {
		return err
	}
	s.push(r)
	if st == n.State {
		return nil
	}
	clear := func(metric string) error {
		rows, err := p.IntoAll[struct {
			ID   string  `json:"id"`
			Root *string `json:"root_alarm_id"`
			Sev  string  `json:"severity"`
		}](ctx, q, "UPDATE alarms SET state='cleared', cleared_at=now() WHERE node_id=$1 AND metric=$2 AND state<>'cleared' RETURNING id,root_alarm_id,severity", r.ID, metric)
		if err != nil {
			return err
		}
		for _, a := range rows {
			// Kök kapanınca hâlâ kapalı olan alt cihazlar bağımsız alarma dönüşür.
			if _, err := q.Exec(ctx, "UPDATE alarms SET root_alarm_id=NULL WHERE root_alarm_id=$1", a.ID); err != nil {
				return err
			}
			if a.Root == nil {
				if err := p.Emit(ctx, q, p.TopicMonitoringCleared, r.ID, map[string]any{"alarm_id": a.ID, "node_id": r.ID, "node_name": n.Name, "metric": metric, "severity": a.Sev, "site_id": n.Site}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	raise := func(metric, sev, msg string) error {
		var root *string
		if err := q.QueryRow(ctx, ancestors+"SELECT coalesce(a.root_alarm_id,a.id)::text FROM up JOIN alarms a ON a.node_id=up.id AND a.state<>'cleared' AND a.metric='availability' WHERE up.depth>0 ORDER BY up.depth DESC LIMIT 1", r.ID).Scan(&root); err != nil && err != pgx.ErrNoRows {
			return err
		}
		id := p.NewID()
		t, err := q.Exec(ctx, "INSERT INTO alarms(id,node_id,metric,severity,message,root_alarm_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING", id, r.ID, metric, sev, msg, root)
		if err != nil || t.RowsAffected() == 0 {
			return err
		}
		if metric == "availability" { // daha önce açılmış alt alarmlar bu kökün altına girer
			if _, err := q.Exec(ctx, "WITH RECURSIVE down(id) AS (SELECT id FROM monitored_nodes WHERE parent_id=$1 UNION SELECT n.id FROM monitored_nodes n JOIN down d ON n.parent_id=d.id) UPDATE alarms SET root_alarm_id=$2 WHERE state<>'cleared' AND id<>$2 AND node_id IN (SELECT id FROM down)", r.ID, or(root, id)); err != nil {
				return err
			}
		}
		if root != nil {
			return nil
		}
		return p.Emit(ctx, q, p.TopicMonitoringAlert, r.ID, map[string]any{"alarm_id": id, "node_id": r.ID, "node_name": n.Name, "metric": metric, "severity": sev, "message": msg, "site_id": n.Site})
	}
	switch st {
	case "down":
		if err := clear("latency"); err != nil {
			return err
		}
		return raise("availability", "critical", fmt.Sprintf(s.Cfg.Tr("%d kontroldür yanıt vermiyor."), n.Fails))
	case "degraded":
		if err := clear("availability"); err != nil {
			return err
		}
		return raise("latency", "medium", fmt.Sprintf(s.Cfg.Tr("Yanıt süresi %.0f ms, eşik %.0f ms."), r.LatencyMS, n.Threshold))
	case "up":
		if err := clear("availability"); err != nil {
			return err
		}
		return clear("latency")
	}
	return nil
}

const ancestors = "WITH RECURSIVE up(id,parent_id,depth) AS (SELECT id,parent_id,0 FROM monitored_nodes WHERE id=$1 UNION SELECT n.id,n.parent_id,up.depth+1 FROM monitored_nodes n JOIN up ON n.id=up.parent_id WHERE up.depth<20) "

func or(a *string, b string) string {
	if a != nil {
		return *a
	}
	return b
}

// push, ölçümü zaman serisi veritabanına (VictoriaMetrics) yazar.
func (s *svc) push(r probe.Result) {
	u := s.Cfg["TSDB_URL"]
	if u == "" {
		return
	}
	up := 0
	if r.OK {
		up = 1
	}
	b := fmt.Sprintf("lms_node_up{node=%q} %d\nlms_node_latency_ms{node=%q} %g\n", r.ID, up, r.ID, r.LatencyMS)
	go func() {
		resp, err := s.HTTP.Post(strings.TrimSuffix(u, "/")+"/api/v1/import/prometheus", "text/plain", bytes.NewBufferString(b))
		if err != nil {
			s.Metrics.Add("tsdb_errors_total", 1)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
}

func (s *svc) metrics(c *p.Ctx) (any, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	var site *string
	if err := c.DB().QueryRow(c, "SELECT site_id::text FROM monitored_nodes WHERE id=$1", id).Scan(&site); err != nil {
		return nil, err
	}
	if err := s.scope(c, site); err != nil {
		return nil, err
	}
	u := s.Cfg["TSDB_URL"]
	if u == "" {
		return nil, p.Unavailable("Zaman serisi veritabanı tanımlı değil")
	}
	q := url.Values{"query": {fmt.Sprintf("lms_node_latency_ms{node=%q}", id)}, "start": {"-24h"}, "step": {"5m"}}
	req, _ := http.NewRequestWithContext(c, "GET", strings.TrimSuffix(u, "/")+"/api/v1/query_range?"+q.Encode(), nil)
	r, err := s.HTTP.Do(req)
	if err != nil {
		return nil, p.Unavailable("Zaman serisi veritabanına ulaşılamıyor")
	}
	defer r.Body.Close()
	var out json.RawMessage
	return out, json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&out)
}

func (s *svc) discover(ctx context.Context) error {
	var j struct {
		ID, CIDR string
		Site     *string `json:"site_id"`
	}
	if err := p.Into(ctx, s.DB, &j, "UPDATE discovery_jobs SET status='running' WHERE id=(SELECT id FROM discovery_jobs WHERE status IN ('pending','running') ORDER BY id LIMIT 1) RETURNING *"); err != nil {
		if pr, _ := p.AsProblem(err); pr.Status == 404 {
			return nil
		}
		return err
	}
	pf, err := netip.ParsePrefix(j.CIDR)
	if err != nil {
		return err
	}
	sem, found := make(chan struct{}, 64), 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for ip := pf.Addr(); pf.Contains(ip); ip = ip.Next() {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			for _, x := range []probe.Check{{Type: "icmp"}, {Type: "tcp", Port: 443}, {Type: "tcp", Port: 22}, {Type: "tcp", Port: 445}} {
				x.Host = ip.String()
				if !probe.Run(ctx, x).OK {
					continue
				}
				t, err := s.DB.Exec(ctx, "INSERT INTO monitored_nodes(id,name,ip,type,check_type,port,site_id) SELECT $1,$2,$2,'other',$3,$4,$5 WHERE NOT EXISTS (SELECT 1 FROM monitored_nodes WHERE ip=$2 AND deleted_at IS NULL)", p.NewID(), x.Host, x.Type, x.Port, j.Site)
				if err == nil && t.RowsAffected() > 0 {
					mu.Lock()
					found++
					mu.Unlock()
				}
				return
			}
		}()
	}
	wg.Wait()
	_, err = s.DB.Exec(ctx, "UPDATE discovery_jobs SET status='completed', found=$2, finished_at=now() WHERE id=$1", j.ID, found)
	return err
}
