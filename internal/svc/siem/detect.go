package siem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"github.com/redis/go-redis/v9"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Def, korelasyon kuralı DSL'idir.
//
//	{"match":{"event.action":"login","event.outcome":"failure"},"group_by":["source.ip"],
//	 "window_sec":300,"threshold":50,"then":{"match":{"event.outcome":"success"}}}
//
// first_seen türü, bir varlığın daha önce görülmemiş değerle davranmasını yakalar (UEBA temeli):
//
//	{"type":"first_seen","match":{…},"entity":"user.name","value":"source.ip","learn_days":14}
type Def struct {
	Type      string         `json:"type,omitempty"`
	Match     map[string]any `json:"match"`
	GroupBy   []string       `json:"group_by,omitempty"`
	WindowSec int            `json:"window_sec,omitempty"`
	Threshold int            `json:"threshold,omitempty"`
	Then      *struct {
		Match map[string]any `json:"match"`
	} `json:"then,omitempty"`
	Entity    string `json:"entity,omitempty"`
	Value     string `json:"value,omitempty"`
	LearnDays int    `json:"learn_days,omitempty"`
	Title     string `json:"title,omitempty"`
}

func (d *Def) Validate() error {
	if len(d.Match) == 0 {
		return p.Invalid("definition.match", "zorunlu")
	}
	for _, m := range []map[string]any{d.Match, thenOf(d)} {
		for k, v := range m {
			switch x := v.(type) {
			case string, float64, bool:
			case []any:
				if len(x) == 0 {
					return p.Invalid("definition.match."+k, "boş liste")
				}
			default:
				return p.Invalid("definition.match."+k, "metin, sayı ya da liste olmalı")
			}
		}
	}
	if d.Type == "first_seen" {
		if d.Entity == "" || d.Value == "" {
			return p.Invalid("definition.entity", "entity ve value zorunlu")
		}
		return nil
	}
	if d.Type != "" && d.Type != "threshold" {
		return p.Invalid("definition.type", "threshold ya da first_seen olmalı")
	}
	if d.Threshold == 0 {
		d.Threshold = 1
	}
	if d.WindowSec == 0 {
		d.WindowSec = 300
	}
	if d.Threshold < 1 || d.Threshold > 100000 || d.WindowSec < 1 || d.WindowSec > 86400 {
		return p.Invalid("definition.threshold", "eşik 1-100000, pencere 1-86400 saniye olmalı")
	}
	return nil
}

func thenOf(d *Def) map[string]any {
	if d.Then == nil {
		return nil
	}
	return d.Then.Match
}

// Matches, alan koşullarını sınar. "*ab*" biçimindeki değer içerme, liste ise "biri" anlamına gelir.
func Matches(m map[string]any, d Doc) bool {
	one := func(want any, have string) bool {
		w := fmt.Sprint(want)
		if s, ok := want.(string); ok && strings.HasPrefix(s, "*") && strings.HasSuffix(s, "*") && len(s) > 2 {
			return strings.Contains(strings.ToLower(have), strings.ToLower(s[1:len(s)-1]))
		}
		return strings.EqualFold(w, have)
	}
	for k, v := range m {
		have := d.str(k)
		if l, ok := v.([]any); ok {
			hit := false
			for _, x := range l {
				hit = hit || one(x, have)
			}
			if !hit {
				return false
			}
		} else if !one(v, have) {
			return false
		}
	}
	return true
}

type rule struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Def      Def       `json:"definition"`
	Mitre    []string  `json:"mitre_tactics"`
	Created  time.Time `json:"created_at"`
}

func groupKey(r *rule, d Doc) (string, map[string]string, bool) {
	ent, parts := map[string]string{}, []string{r.ID}
	for _, g := range r.Def.GroupBy {
		v := d.str(g)
		if v == "" {
			return "", nil, false
		}
		ent[g] = v
		parts = append(parts, v)
	}
	return strings.Join(parts, "|"), ent, true
}

type hit struct {
	rule     *rule
	key      string
	ent      map[string]string
	count    int
	refs     []string
	from, to time.Time
	last     Doc
}

// detect, zenginleştirilmiş kayıtları kurallardan geçirir. Pencere sayaçları Redis'tedir:
// birden çok kopya aynı grubu birlikte sayar, yinelenen kayıt aynı üye olduğu için iki kez sayılmaz.
func (s *svc) detect(ctx context.Context, recs []*kgo.Record) error {
	rules := s.currentRules()
	type probe struct {
		r        *rule
		key      string
		ent      map[string]string
		doc      Doc
		n        *redis.IntCmd
		firstOK  *redis.ZSliceCmd
		lastThen *redis.ZSliceCmd
	}
	var ps []*probe
	pipe := s.Redis.Pipeline()
	touched := map[string]*probe{}
	for _, rec := range recs {
		var d Doc
		if err := json.Unmarshal(rec.Value, &d); err != nil {
			if err := s.DeadLetter(ctx, rec, err); err != nil {
				return err
			}
			continue
		}
		for _, r := range rules {
			if r.Def.Type == "first_seen" {
				if Matches(r.Def.Match, d) {
					if err := s.firstSeen(ctx, r, d); err != nil {
						return err
					}
				}
				continue
			}
			isMain := Matches(r.Def.Match, d)
			isThen := r.Def.Then != nil && Matches(r.Def.Then.Match, d) && !isMain
			if !isMain && !isThen {
				continue
			}
			key, ent, ok := groupKey(r, d)
			if !ok {
				continue
			}
			base, ttl := "corr:"+p.HashToken(key), time.Duration(r.Def.WindowSec)*time.Second
			t := d.time()
			set := base
			if isThen {
				set = base + ":then"
			}
			pipe.ZAdd(ctx, set, redis.Z{Score: float64(t.UnixMilli()), Member: d.str("event.id") + "\x00" + summary(d) + "\x00" + d.str("event.outcome")})
			pipe.Expire(ctx, set, ttl+time.Minute)
			if x := touched[base]; x != nil {
				if t.After(x.doc.time()) {
					x.doc = d
				}
			} else {
				touched[base] = &probe{r: r, key: key, ent: ent, doc: d}
				ps = append(ps, touched[base])
			}
		}
	}
	if len(ps) == 0 {
		return nil
	}
	for _, x := range ps {
		base, end := "corr:"+p.HashToken(x.key), x.doc.time()
		min := strconv.FormatInt(end.Add(-time.Duration(x.r.Def.WindowSec)*time.Second).UnixMilli(), 10)
		pipe.ZRemRangeByScore(ctx, base, "-inf", "("+strconv.FormatInt(end.Add(-2*time.Duration(x.r.Def.WindowSec)*time.Second).UnixMilli(), 10))
		x.n = pipe.ZCount(ctx, base, min, "+inf")
		x.firstOK = pipe.ZRangeWithScores(ctx, base, 0, 0)
		x.lastThen = pipe.ZRevRangeWithScores(ctx, base+":then", 0, 0)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("korelasyon durumu yazılamadı: %w", err)
	}
	for _, x := range ps {
		if x.n.Val() < int64(x.r.Def.Threshold) {
			continue
		}
		if x.r.Def.Then != nil {
			f, l := x.firstOK.Val(), x.lastThen.Val()
			if len(f) == 0 || len(l) == 0 || l[0].Score < f[0].Score {
				continue
			}
		}
		if err := s.fire(ctx, x.r, x.key, x.ent, x.doc, int(x.n.Val())); err != nil {
			return err
		}
	}
	return nil
}

func summary(d Doc) string {
	m := d.str("message")
	if m == "" {
		m = d.str("event.action") + " " + d.str("user.name")
	}
	if len(m) > 300 {
		m = strings.ToValidUTF8(m[:300], "")
	}
	return m
}

func (s *svc) firstSeen(ctx context.Context, r *rule, d Doc) error {
	ent, val := d.str(r.Def.Entity), d.str(r.Def.Value)
	if ent == "" || val == "" {
		return nil
	}
	learn := r.Def.LearnDays
	if learn == 0 {
		learn = 14
	}
	fresh := false
	err := s.Tx(ctx, func(tx pgx.Tx) error {
		var known bool // varlığın öğrenme süresi dolmuş bir geçmişi var mı
		if err := tx.QueryRow(ctx, "SELECT coalesce(min(first_seen_at)<$3::timestamptz-make_interval(days=>$4),false) FROM ueba_baselines WHERE rule_id=$1 AND entity=$2", r.ID, ent, d.time(), learn).Scan(&known); err != nil {
			return err
		}
		var ins bool
		if err := tx.QueryRow(ctx, "INSERT INTO ueba_baselines VALUES($1,$2,$3,$4,$4) ON CONFLICT (rule_id,entity,value) DO UPDATE SET last_seen_at=greatest(ueba_baselines.last_seen_at,excluded.last_seen_at) RETURNING xmax=0", r.ID, ent, val, d.time()).Scan(&ins); err != nil {
			return err
		}
		fresh = known && ins
		return nil
	})
	if err != nil || !fresh {
		return err
	}
	return s.fire(ctx, r, r.ID+"|"+ent+"|"+val, map[string]string{r.Def.Entity: ent, r.Def.Value: val}, d, 1)
}

var base = map[string]int{"critical": 75, "high": 60, "medium": 40, "low": 20}

// Risk, 0-100 arası puan üretir: önem + ayrıcalıklı hesap + tehdit istihbaratı + eşiğin aşılma oranı.
func Risk(sev string, d Doc, count, threshold int) int {
	n := base[sev]
	if d["user.privileged"] == true {
		n += 12
	}
	if d["threat.matched"] == true {
		n += 12
	}
	if threshold > 1 {
		n += min(10, 5*(count-threshold)/threshold)
	}
	return min(100, n)
}

// fire, olayı açar ya da aynı kural ve varlık için açık olanı günceller.
func (s *svc) fire(ctx context.Context, r *rule, key string, ent map[string]string, d Doc, count int) error {
	for _, k := range []string{"source.ip", "user.name", "host.name", "device_id"} {
		if v := d.str(k); v != "" && ent[k] == "" {
			ent[k] = v
		}
	}
	title := r.Name
	if r.Def.Title != "" {
		title = r.Def.Title
	}
	risk := Risk(r.Severity, d, count, r.Def.Threshold)
	base := "corr:" + p.HashToken(key)
	type ev struct {
		ref, sum, out string
		at            time.Time
	}
	var evs []ev
	for _, set := range []string{base, base + ":then"} {
		zs, err := s.Redis.ZRevRangeWithScores(ctx, set, 0, 99).Result()
		if err != nil {
			return err
		}
		for _, z := range zs {
			f := strings.SplitN(fmt.Sprint(z.Member), "\x00", 3)
			if len(f) == 3 {
				evs = append(evs, ev{f[0], f[1], f[2], time.UnixMilli(int64(z.Score))})
			}
		}
	}
	if len(evs) == 0 {
		evs = []ev{{d.str("event.id"), summary(d), d.str("event.outcome"), d.time()}}
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].at.Before(evs[j].at) })
	return s.Tx(ctx, func(tx pgx.Tx) error {
		var id string
		var created bool
		if err := tx.QueryRow(ctx, `INSERT INTO incidents(id,title,severity,risk_score,rule_id,rule_name,mitre_tactics,entities,dedupe_key,event_count,first_seen_at,last_seen_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT (dedupe_key) WHERE status IN ('new','investigating') DO UPDATE SET risk_score=greatest(incidents.risk_score,excluded.risk_score), entities=excluded.entities||incidents.entities, event_count=greatest(incidents.event_count,excluded.event_count), last_seen_at=greatest(incidents.last_seen_at,excluded.last_seen_at) RETURNING id, xmax=0`,
			p.NewID(), title, r.Severity, risk, r.ID, r.Name, r.Mitre, ent, key, count, evs[0].at, evs[len(evs)-1].at).Scan(&id, &created); err != nil {
			return err
		}
		for _, e := range evs {
			if _, err := tx.Exec(ctx, "INSERT INTO incident_events VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", id, e.ref, e.at, e.sum, e.out); err != nil {
				return err
			}
		}
		if !created {
			return nil
		}
		s.Metrics.Add("incidents_created_total", 1, "severity", r.Severity)
		return p.Emit(ctx, tx, p.TopicSiemAlert, id, map[string]any{"incident_id": id, "title": title, "severity": r.Severity, "risk_score": risk, "rule": r.Name, "entities": ent, "device_id": ent["device_id"]})
	})
}

func (s *svc) currentRules() []*rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rules
}

// reload, kuralları, ayrıştırma profillerini ve tehdit göstergelerini belleğe alır.
func (s *svc) reload(ctx context.Context) error {
	rs, err := p.IntoAll[*rule](ctx, s.DB, "SELECT * FROM correlation_rules WHERE is_active")
	if err != nil {
		return err
	}
	ps, err := p.IntoAll[struct {
		Pattern string            `json:"pattern"`
		Fields  map[string]string `json:"fields"`
	}](ctx, s.DB, "SELECT pattern,fields FROM parse_profiles WHERE is_active ORDER BY priority")
	if err != nil {
		return err
	}
	prof := []profile{}
	for _, x := range ps {
		if re, err := compile(x.Pattern); err == nil {
			prof = append(prof, profile{re, x.Fields})
		}
	}
	iocs := map[string]bool{}
	rows, err := s.DB.Query(ctx, "SELECT DISTINCT value FROM iocs")
	if err != nil {
		return err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		iocs[v] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	priv := map[string]bool{}
	us, err := p.IntoAll[struct{ Email string }](ctx, s.DB, "SELECT email FROM privileged_users")
	if err != nil {
		return err
	}
	for _, u := range us {
		e := strings.ToLower(u.Email)
		priv[e] = true
		if n, _, ok := strings.Cut(e, "@"); ok {
			priv[n] = true
		}
	}
	for _, r := range rs {
		_ = r.Def.Validate()
	}
	s.mu.Lock()
	s.rules, s.profiles, s.iocs, s.priv = rs, prof, iocs, priv
	s.mu.Unlock()
	return nil
}
