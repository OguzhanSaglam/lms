// Package siem: log toplama, normalize etme, indeksleme, korelasyon ve olay yönetimi.
package siem

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
	"github.com/twmb/franz-go/pkg/kgo"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "siem", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	s3   *p.S3
	seal *p.Sealer
	os   string // OpenSearch adresi

	mu       sync.RWMutex
	rules    []*rule
	profiles []profile
	iocs     map[string]bool
	priv     map[string]bool
}

func compile(pat string) (*regexp.Regexp, error) { return regexp.Compile(pat) }

var seedRules = []struct{ name, title, sev, def, mitre string }{
	{"Kaba kuvvet ve ardından giriş", "Parola denemeleri sonrası başarılı giriş", "critical", `{"match":{"event.action":["login","identity.login"],"event.outcome":"failure"},"group_by":["source.ip"],"window_sec":300,"threshold":50,"then":{"match":{"event.action":["login","identity.login"],"event.outcome":"success"}}}`, "TA0006 Kimlik bilgisi erişimi"},
	{"Parola püskürtme", "Tek adresten çok sayıda başarısız giriş", "medium", `{"match":{"event.action":["login","identity.login"],"event.outcome":"failure"},"group_by":["source.ip"],"window_sec":600,"threshold":100}`, "TA0006 Kimlik bilgisi erişimi"},
	{"Ayrıcalıklı grup değişikliği", "Yönetici grubuna üye eklendi", "high", `{"match":{"event.action":"group-add","group.name":["Domain Admins","Enterprise Admins","Administrators","Schema Admins"]},"group_by":["group.name","user.name"],"window_sec":3600,"threshold":1}`, "TA0003 Kalıcılık"},
	{"Denetim günlüğü silindi", "Güvenlik günlüğü temizlendi", "critical", `{"match":{"event.action":"log-clear"},"group_by":["host.name"],"window_sec":3600,"threshold":1}`, "TA0005 Savunmadan kaçınma"},
	{"Tehdit istihbaratı eşleşmesi", "Bilinen zararlı adresle iletişim", "high", `{"match":{"threat.matched":"true"},"group_by":["threat.indicator"],"window_sec":86400,"threshold":1}`, "TA0011 Komuta kontrol"},
	{"Yetkisiz işlem denemeleri", "Konsolda art arda yetki reddi", "medium", `{"match":{"log.source":"lms-audit","event.outcome":"denied"},"group_by":["user.name"],"window_sec":600,"threshold":10}`, "TA0004 Yetki yükseltme"},
	{"Yeni adresten giriş", "Kullanıcı ilk kez bu adresten giriş yaptı", "low", `{"type":"first_seen","match":{"event.action":["login","identity.login"],"event.outcome":"success"},"entity":"user.name","value":"source.ip","learn_days":14}`, "TA0001 İlk erişim"},
}

func initService(ctx context.Context, a *p.App) error {
	if err := a.Cfg.Need("REDIS_URL", "KAFKA_BROKERS"); err != nil {
		return err
	}
	s := &svc{App: a, os: strings.TrimSuffix(a.Cfg["OPENSEARCH_URL"], "/")}
	var err error
	if s.s3, err = a.S3(); err != nil {
		return err
	}
	if err := s.s3.EnsureBucket(ctx); err != nil {
		return err
	}
	if s.seal, err = a.Sealer("siem-cold"); err != nil {
		return err
	}
	fresh, err := a.Empty(ctx, "correlation_rules")
	if err != nil {
		return err
	}
	for _, r := range seedRules {
		if !fresh {
			break
		}
		var d map[string]any
		if err := json.Unmarshal([]byte(r.def), &d); err != nil {
			return err
		}
		d["title"] = a.Cfg.Tr(r.title)
		if _, err := a.DB.Exec(ctx, "INSERT INTO correlation_rules(id,name,severity,definition,mitre_tactics) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", p.NewID(), a.Cfg.Tr(r.name), r.sev, d, []string{a.Cfg.Tr(r.mitre)}); err != nil {
			return err
		}
	}
	if err := s.reload(ctx); err != nil {
		return err
	}
	onUser := func(ctx context.Context, q p.Querier, e *p.Event) error {
		var u struct {
			ID, Email, Status string
			UserID            string   `json:"user_id"`
			Permissions       []string `json:"permissions"`
		}
		if err := e.Decode(&u); err != nil {
			return err
		}
		priv := false
		for _, x := range u.Permissions {
			priv = priv || x == "*" || strings.HasPrefix(x, "pam.") || x == "identity.manage"
		}
		if !priv || u.Status != "active" {
			_, err := q.Exec(ctx, "DELETE FROM privileged_users WHERE user_id=$1", u.UserID)
			return err
		}
		_, err := q.Exec(ctx, "INSERT INTO privileged_users VALUES($1,$2) ON CONFLICT (user_id) DO UPDATE SET email=excluded.email", u.UserID, u.Email)
		return err
	}
	a.On(p.TopicUserCreated, onUser)
	a.On(p.TopicUserUpdated, onUser)
	a.On(p.TopicUserDeleted, onUser)

	a.Go(func(ctx context.Context) {
		t := time.NewTicker(a.Cfg.Dur("RULE_RELOAD", 15*time.Second))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := s.reload(ctx); err != nil && ctx.Err() == nil {
					a.Log.ErrorContext(ctx, "kurallar yenilenemedi", "err", err)
				}
			}
		}
	})
	// Aşamalar ayrı tüketici gruplarıdır: biri yavaşlasa da diğerleri ve toplama devam eder.
	a.Go(func(ctx context.Context) { a.Consume(ctx, "lms-siem-normalize", []string{p.TopicLogRaw}, s.normalize) })
	a.Go(func(ctx context.Context) { a.Consume(ctx, "lms-siem-enrich", []string{p.TopicLogNormalized}, s.enrich) })
	a.Go(func(ctx context.Context) { a.Consume(ctx, "lms-siem-detect", []string{p.TopicLogEnriched}, s.detect) })
	a.Go(func(ctx context.Context) {
		a.Consume(ctx, "lms-siem-cold", []string{p.TopicLogRaw}, s.archive, kgo.FetchMinBytes(int32(a.Cfg.Int("COLD_MIN_BYTES", 4<<20))), kgo.FetchMaxWait(a.Cfg.Dur("COLD_MAX_WAIT", 60*time.Second)))
	})
	if s.os != "" {
		if err := s.setupIndex(ctx); err != nil {
			a.Log.WarnContext(ctx, "OpenSearch şablonu yazılamadı, yeniden denenecek", "err", err)
		}
		a.Go(func(ctx context.Context) { a.Consume(ctx, "lms-siem-index", []string{p.TopicLogEnriched}, s.index) })
	} else {
		a.Log.Warn("OPENSEARCH_URL tanımlı değil: log arama kapalı, kayıtlar yalnızca soğuk depoya yazılır")
	}
	if addr := a.Cfg["SYSLOG_ADDR"]; addr != "" {
		if err := s.syslog(addr); err != nil {
			return err
		}
	}
	a.Every("threat-feeds", a.Cfg.Dur("FEED_INTERVAL", 6*time.Hour), s.syncFeeds)
	a.Every("retention", 6*time.Hour, s.retention)
	s.routes()
	return nil
}

// ---- Toplama ----

func (s *svc) produce(ctx context.Context, recs []*kgo.Record) error {
	if len(recs) == 0 {
		return nil
	}
	return s.Kafka.ProduceSync(ctx, recs...).FirstErr()
}

func rawRecord(r Raw) *kgo.Record {
	r.ID = p.NewID()
	b, _ := json.Marshal(r)
	key := r.PeerIP
	if key == "" {
		key = r.Source
	}
	return &kgo.Record{Topic: p.TopicLogRaw, Key: []byte(key), Value: b}
}

// syslog, UDP ve TCP dinler. Kafka'ya yazılamayan TCP kaydı onaylanmaz; bağlantı geri basınçla yavaşlar.
func (s *svc) syslog(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	if u, ok := pc.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(16 << 20)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	emit := func(ctx context.Context, peer, line string) {
		line = strings.TrimRight(line, "\r\n\x00")
		if line == "" {
			return
		}
		s.Metrics.Add("syslog_received_total", 1)
		s.Kafka.Produce(ctx, rawRecord(Raw{Source: peer, Type: "syslog", ReceivedAt: time.Now().UTC(), PeerIP: peer, Raw: strings.ToValidUTF8(line, "")}), func(_ *kgo.Record, err error) {
			if err != nil {
				s.Metrics.Add("syslog_produce_errors_total", 1)
				s.Log.Error("syslog kaydı kuyruğa yazılamadı", "err", err)
			}
		})
	}
	s.Go(func(ctx context.Context) {
		go func() { <-ctx.Done(); pc.Close() }()
		buf := make([]byte, 64<<10)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(a.String())
			emit(context.WithoutCancel(ctx), host, string(buf[:n]))
		}
	})
	lns := []net.Listener{ln}
	if t := s.Cfg["SYSLOG_TLS_ADDR"]; t != "" { // RFC 5425
		crt, err := tls.X509KeyPair([]byte(s.Cfg["TLS_CERT"]), []byte(s.Cfg["TLS_KEY"]))
		if err != nil {
			return fmt.Errorf("SYSLOG_TLS_ADDR için TLS_CERT/TLS_KEY gerekli: %w", err)
		}
		tl, err := tls.Listen("tcp", t, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{crt}})
		if err != nil {
			return err
		}
		lns = append(lns, tl)
	}
	accept := func(ctx context.Context, ln net.Listener) {
		go func() { <-ctx.Done(); ln.Close() }()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
				r := bufio.NewReaderSize(c, 64<<10)
				for {
					_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
					line, err := readFrame(r)
					if line != "" {
						emit(context.WithoutCancel(ctx), host, line)
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}
	for _, l := range lns {
		s.Go(func(ctx context.Context) { accept(ctx, l) })
	}
	s.OnStop(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Kafka.Flush(c)
	})
	return nil
}

// readFrame, RFC 6587 uzunluk önekli ve satır sonlu çerçeveleri okur.
func readFrame(r *bufio.Reader) (string, error) {
	b, err := r.Peek(1)
	if err != nil {
		return "", err
	}
	if b[0] >= '1' && b[0] <= '9' {
		l, err := r.ReadString(' ')
		var n int
		if _, e := fmt.Sscanf(l, "%d ", &n); err == nil && e == nil && n > 0 && n <= 1<<20 {
			buf := make([]byte, n)
			_, err := io.ReadFull(r, buf)
			return string(buf), err
		}
		return "", errors.New("çerçeve hatalı")
	}
	var sb strings.Builder
	for {
		part, pfx, err := r.ReadLine()
		if sb.Len() < 1<<20 {
			sb.Write(part)
		}
		if err != nil || !pfx {
			return sb.String(), err
		}
	}
}

// ---- Hat ----

func (s *svc) normalize(ctx context.Context, recs []*kgo.Record) error {
	s.mu.RLock()
	prof := s.profiles
	s.mu.RUnlock()
	out := make([]*kgo.Record, 0, len(recs))
	for _, r := range recs {
		raw, err := decodeRaw(r.Value)
		if err != nil {
			if err := s.DeadLetter(ctx, r, err); err != nil {
				return err
			}
			continue
		}
		b, err := json.Marshal(Normalize(raw, prof))
		if err != nil {
			return err
		}
		out = append(out, &kgo.Record{Topic: p.TopicLogNormalized, Key: r.Key, Value: b})
	}
	s.Metrics.Add("siem_normalized_total", float64(len(out)))
	return s.produce(ctx, out)
}

func (s *svc) enrich(ctx context.Context, recs []*kgo.Record) error {
	s.mu.RLock()
	iocs, priv := s.iocs, s.priv
	s.mu.RUnlock()
	out := make([]*kgo.Record, 0, len(recs))
	for _, r := range recs {
		var d Doc
		if err := json.Unmarshal(r.Value, &d); err != nil {
			if err := s.DeadLetter(ctx, r, err); err != nil {
				return err
			}
			continue
		}
		for _, k := range []string{"source.ip", "destination.ip", "destination.domain", "file.hash.sha256"} {
			if v := strings.ToLower(d.str(k)); v != "" && iocs[v] {
				d["threat.matched"], d["threat.indicator"] = true, v
			}
		}
		if u := strings.ToLower(d.str("user.name")); u != "" && priv[u] {
			d["user.privileged"] = true
		}
		if a, err := netip.ParseAddr(d.str("source.ip")); err == nil {
			d["source.internal"] = a.IsPrivate() || a.IsLoopback()
		}
		b, err := json.Marshal(d)
		if err != nil {
			return err
		}
		out = append(out, &kgo.Record{Topic: p.TopicLogEnriched, Key: r.Key, Value: b})
	}
	return s.produce(ctx, out)
}

func (s *svc) osCall(ctx context.Context, method, path string, body io.Reader, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.os+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if u := s.Cfg["OPENSEARCH_USER"]; u != "" {
		req.SetBasicAuth(u, s.Cfg["OPENSEARCH_PASSWORD"])
	}
	r, err := s.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return r.StatusCode, err
	}
	if r.StatusCode >= 300 {
		return r.StatusCode, fmt.Errorf("OpenSearch %d: %.300s", r.StatusCode, b)
	}
	if out != nil {
		return r.StatusCode, json.Unmarshal(b, out)
	}
	return r.StatusCode, nil
}

func (s *svc) setupIndex(ctx context.Context) error {
	ip := map[string]any{"type": "ip", "ignore_malformed": true}
	tpl := map[string]any{"index_patterns": []string{"logs-*"}, "template": map[string]any{
		"settings": map[string]any{"number_of_shards": s.Cfg.Int("OPENSEARCH_SHARDS", 3), "number_of_replicas": s.Cfg.Int("OPENSEARCH_REPLICAS", 1), "refresh_interval": "5s", "index.mapping.total_fields.limit": 2000},
		"mappings": map[string]any{"dynamic_templates": []any{map[string]any{"strings": map[string]any{"match_mapping_type": "string", "mapping": map[string]any{"type": "keyword", "ignore_above": 1024}}}},
			"properties": map[string]any{"@timestamp": map[string]string{"type": "date"}, "message": map[string]string{"type": "text"}, "source.ip": ip, "destination.ip": ip, "observer.ip": ip}}}}
	b, _ := json.Marshal(tpl)
	_, err := s.osCall(ctx, "PUT", "/_index_template/lms-logs", bytes.NewReader(b), nil)
	return err
}

// index, kayıtları günlük indekse yazar. Belge kimliği olay kimliğidir: yeniden işleme çift kayıt üretmez.
func (s *svc) index(ctx context.Context, recs []*kgo.Record) error {
	pending := recs
	for len(pending) > 0 {
		var buf bytes.Buffer
		for _, r := range pending {
			var d Doc
			_ = json.Unmarshal(r.Value, &d)
			m, _ := json.Marshal(map[string]any{"index": map[string]string{"_index": "logs-" + d.time().UTC().Format("2006.01.02"), "_id": d.str("event.id")}})
			buf.Write(m)
			buf.WriteByte('\n')
			buf.Write(r.Value)
			buf.WriteByte('\n')
		}
		var out struct {
			Errors bool
			Items  []map[string]struct {
				Status int
				Error  json.RawMessage
			}
		}
		if _, err := s.osCall(ctx, "POST", "/_bulk", &buf, &out); err != nil {
			return err // parti kuyrukta kalır, yeniden denenir
		}
		if !out.Errors {
			s.Metrics.Add("siem_indexed_total", float64(len(pending)))
			return nil
		}
		var retry []*kgo.Record
		for i, it := range out.Items {
			for _, x := range it {
				switch {
				case x.Status < 300:
					s.Metrics.Add("siem_indexed_total", 1)
				case x.Status == 429 || x.Status >= 500:
					retry = append(retry, pending[i])
				default: // biçim hatası yeniden denemeyle düzelmez
					if err := s.DeadLetter(ctx, pending[i], fmt.Errorf("indekslenemedi: %.200s", x.Error)); err != nil {
						return err
					}
				}
			}
		}
		if pending = retry; len(pending) > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	}
	return nil
}

// archive, ham kayıtları sıkıştırıp şifreleyerek uzun süreli depoya yazar.
func (s *svc) archive(ctx context.Context, recs []*kgo.Record) error {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	for _, r := range recs {
		_, _ = z.Write(r.Value)
		_, _ = z.Write([]byte("\n"))
	}
	if err := z.Close(); err != nil {
		return err
	}
	f, l := recs[0], recs[len(recs)-1]
	key := fmt.Sprintf("siem-cold/%s/p%03d-%020d-%020d.ndjson.gz.enc", f.Timestamp.UTC().Format("2006/01/02"), f.Partition, f.Offset, l.Offset)
	b := s.seal.Seal(buf.Bytes(), key)
	h := sha256.Sum256(b)
	if err := s.s3.Put(ctx, key, bytes.NewReader(b), int64(len(b)), hex.EncodeToString(h[:])); err != nil {
		return err
	}
	s.Metrics.Add("siem_archived_total", float64(len(recs)))
	return nil
}

func (s *svc) retention(ctx context.Context) error {
	if s.os == "" {
		return nil
	}
	if err := s.setupIndex(ctx); err != nil {
		return err
	}
	var idx []struct{ Index string }
	if _, err := s.osCall(ctx, "GET", "/_cat/indices/logs-*?format=json&h=index", nil, &idx); err != nil {
		return err
	}
	cut := time.Now().UTC().AddDate(0, 0, -s.Cfg.Int("HOT_DAYS", 30))
	for _, x := range idx {
		if t, err := time.Parse("logs-2006.01.02", x.Index); err == nil && t.Before(cut) {
			if _, err := s.osCall(ctx, "DELETE", "/"+x.Index, nil, nil); err != nil {
				return err
			}
			s.Log.InfoContext(ctx, "süresi dolan sıcak indeks silindi", "index", x.Index)
		}
	}
	return nil
}

func (s *svc) syncFeeds(ctx context.Context) error {
	fs, err := p.IntoAll[struct{ ID, URL string }](ctx, s.DB, "SELECT id,url FROM threat_feeds WHERE is_active")
	if err != nil {
		return err
	}
	for _, f := range fs {
		if err := s.syncFeed(ctx, f.ID, f.URL); err != nil {
			s.Log.ErrorContext(ctx, "tehdit kaynağı alınamadı", "feed", f.ID, "err", err)
			_, _ = s.DB.Exec(ctx, "UPDATE threat_feeds SET last_error=$2 WHERE id=$1", f.ID, err.Error())
		}
	}
	return nil
}

func (s *svc) syncFeed(ctx context.Context, id, url string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	r, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("sunucu %d döndürdü", r.StatusCode)
	}
	vals := []string{}
	sc := bufio.NewScanner(io.LimitReader(r.Body, 128<<20))
	for sc.Scan() { // satır başına bir gösterge; # ve ; açıklamadır
		l := strings.ToLower(strings.TrimSpace(sc.Text()))
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		vals = append(vals, strings.FieldsFunc(l, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' || c == ';' })[0])
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(vals) == 0 {
		return errors.New("kaynak boş döndü")
	}
	return s.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM iocs WHERE feed_id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO iocs SELECT unnest($2::text[]), $1 ON CONFLICT DO NOTHING", id, vals); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE threat_feeds SET last_sync_at=now(), last_error='', ioc_count=(SELECT count(*) FROM iocs WHERE feed_id=$1) WHERE id=$1", id)
		return err
	})
}

// ---- API ----

func (s *svc) routes() {
	// Harici toplayıcılar için HTTP girişi: satır başına bir JSON ya da metin kaydı.
	s.Public("POST /api/v1/siem/ingest", func(c *p.Ctx) (any, error) {
		var name string
		if err := s.DB.QueryRow(c, "SELECT name FROM log_sources WHERE token_hash=$1 AND is_active", p.HashToken(p.Bearer(c.R))).Scan(&name); err != nil {
			return nil, p.Unauthorized("Kaynak anahtarı geçersiz")
		}
		now, recs := time.Now().UTC(), []*kgo.Record{}
		sc := bufio.NewScanner(c.R.Body)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if l := strings.TrimSpace(sc.Text()); l != "" {
				recs = append(recs, rawRecord(Raw{Source: name, Type: "text", ReceivedAt: now, PeerIP: p.ClientIP(c.R), Raw: strings.ToValidUTF8(l, "")}))
			}
		}
		if err := sc.Err(); err != nil {
			return nil, p.BadRequest("Gövde okunamadı")
		}
		if err := s.produce(c, recs); err != nil {
			return nil, p.Unavailable("Kayıtlar kuyruğa yazılamadı, yeniden gönderin")
		}
		c.Status(202)
		return map[string]int{"accepted": len(recs)}, nil
	})
	global := func(h p.Handler) p.Handler { // log verisi şubeye göre ayrılmaz; yalnızca global kapsam görebilir
		return func(c *p.Ctx) (any, error) {
			if err := c.RequireGlobal(); err != nil {
				return nil, err
			}
			return h(c)
		}
	}
	s.Read("GET /api/v1/siem/sources", "siem.read", global(func(c *p.Ctx) (any, error) {
		return c.Query("SELECT id,name,type,address,is_active,created_at FROM log_sources WHERE true").Page()
	}))
	s.Write("POST /api/v1/siem/sources", "siem.manage", "siem.source.create", global(func(c *p.Ctx) (any, error) {
		var in struct{ Name string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		id, tok := p.NewID(), p.RandomToken(32)
		c.Target("log_source", id, in)
		if _, err := c.Exec("INSERT INTO log_sources(id,name,type,token_hash) VALUES($1,$2,'http',$3)", id, in.Name, p.HashToken(tok)); err != nil {
			return nil, err
		}
		c.Status(201)
		return map[string]string{"id": id, "name": in.Name, "token": tok}, nil
	}))
	s.Read("GET /api/v1/siem/incidents", "siem.read", global(func(c *p.Ctx) (any, error) {
		return c.Query("SELECT * FROM incidents WHERE true").Eq("status", "status").Eq("severity", "severity").Search("search", "title", "rule_name", "entities").Page()
	}))
	s.Read("GET /api/v1/siem/incidents/{id}", "siem.read", global(func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.One("SELECT i.*, coalesce((SELECT jsonb_agg(e ORDER BY e.occurred_at DESC) FROM (SELECT event_ref,occurred_at,summary,outcome FROM incident_events WHERE incident_id=i.id ORDER BY occurred_at DESC LIMIT 100) e),'[]') AS events FROM incidents i WHERE i.id=$1", id)
	}))
	s.Write("PATCH /api/v1/siem/incidents/{id}", "siem.manage", "siem.incident.update", global(func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			Status string  `json:"status"`
			Note   *string `json:"note"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("siem_incident", id, in)
		return c.One(`UPDATE incidents SET status=coalesce(nullif($2,''),status), note=coalesce($3,note), assigned_to=CASE WHEN $2='investigating' THEN $4 ELSE assigned_to END, assigned_name=CASE WHEN $2='investigating' THEN $5 ELSE assigned_name END,
			closed_at=CASE WHEN $2 IN ('resolved','false_positive') THEN now() WHEN $2<>'' THEN NULL ELSE closed_at END WHERE id=$1 RETURNING *`, id, in.Status, in.Note, c.P.ID, c.P.Name)
	}))
	s.Read("GET /api/v1/siem/rules", "siem.read", global(func(c *p.Ctx) (any, error) {
		return c.Query("SELECT * FROM correlation_rules WHERE true").Page()
	}))
	s.Write("POST /api/v1/siem/rules", "siem.manage", "siem.rule.create", global(func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string   `json:"name"`
			Severity string   `json:"severity"`
			Def      Def      `json:"definition"`
			Mitre    []string `json:"mitre_tactics"`
		}{Severity: "high", Mitre: []string{}}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Name == "" {
			return nil, p.Invalid("name", "zorunlu")
		}
		if err := in.Def.Validate(); err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("siem_rule", id, in)
		c.Status(201)
		c.After(func() { _ = s.reload(context.WithoutCancel(c)) })
		return c.One("INSERT INTO correlation_rules(id,name,severity,definition,mitre_tactics) VALUES($1,$2,$3,$4,$5) RETURNING *", id, in.Name, in.Severity, in.Def, in.Mitre)
	}))
	s.Write("PATCH /api/v1/siem/rules/{id}", "siem.manage", "siem.rule.update", global(func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			Active bool `json:"is_active"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("siem_rule", id, in)
		c.After(func() { _ = s.reload(context.WithoutCancel(c)) })
		return c.One("UPDATE correlation_rules SET is_active=$2, updated_at=now() WHERE id=$1 RETURNING *", id, in.Active)
	}))
	s.Read("GET /api/v1/siem/parse-profiles", "siem.read", global(func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM parse_profiles WHERE true").Page() }))
	s.Write("POST /api/v1/siem/parse-profiles", "siem.manage", "siem.parse_profile.create", global(func(c *p.Ctx) (any, error) {
		in := struct {
			Name     string            `json:"name"`
			Pattern  string            `json:"pattern"`
			Fields   map[string]string `json:"fields"`
			Priority int               `json:"priority"`
		}{Fields: map[string]string{}, Priority: 100}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if _, err := compile(in.Pattern); err != nil || in.Pattern == "" {
			return nil, p.Invalid("pattern", "geçerli bir düzenli ifade değil")
		}
		id := p.NewID()
		c.Target("parse_profile", id, in)
		c.Status(201)
		c.After(func() { _ = s.reload(context.WithoutCancel(c)) })
		return c.One("INSERT INTO parse_profiles(id,name,pattern,fields,priority) VALUES($1,$2,$3,$4,$5) RETURNING *", id, in.Name, in.Pattern, in.Fields, in.Priority)
	}))
	s.Read("GET /api/v1/siem/threat-feeds", "siem.read", global(func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM threat_feeds WHERE true").Page() }))
	s.Write("POST /api/v1/siem/threat-feeds", "siem.manage", "siem.threat_feed.create", global(func(c *p.Ctx) (any, error) {
		var in struct{ Name, URL string }
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(in.URL, "https://") && !s.Cfg.Bool("ALLOW_HTTP_FEEDS", false) {
			return nil, p.Invalid("url", "https:// adresi olmalı")
		}
		id := p.NewID()
		c.Target("threat_feed", id, in)
		c.Status(201)
		c.After(func() {
			go func() {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(c), 5*time.Minute)
				defer cancel()
				if err := s.syncFeed(ctx, id, in.URL); err == nil {
					_ = s.reload(ctx)
				}
			}()
		})
		return c.One("INSERT INTO threat_feeds(id,name,url) VALUES($1,$2,$3) RETURNING *", id, in.Name, in.URL)
	}))
	s.Write("POST /api/v1/siem/search", "siem.read", "siem.search", global(s.search)) // kimin neyi aradığı denetime yazılır
}

func (s *svc) search(c *p.Ctx) (any, error) {
	in := struct {
		Q       string `json:"q"`
		Minutes int    `json:"minutes"`
		Size    int    `json:"size"`
		After   []any  `json:"search_after"`
	}{Minutes: 60, Size: 50}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	c.Target("log_search", "", in)
	if s.os == "" {
		return nil, p.Unavailable("Log arama için OpenSearch bağlantısı tanımlı değil")
	}
	if in.Size < 1 || in.Size > 500 || in.Minutes < 1 {
		return nil, p.Invalid("size", "1 ile 500 arasında olmalı")
	}
	filter := []any{map[string]any{"range": map[string]any{"@timestamp": map[string]string{"gte": fmt.Sprintf("now-%dm", in.Minutes)}}}}
	if strings.TrimSpace(in.Q) != "" {
		filter = append(filter, map[string]any{"query_string": map[string]any{"query": in.Q, "default_field": "message", "allow_leading_wildcard": false}})
	}
	body := map[string]any{"size": in.Size, "sort": []any{map[string]string{"@timestamp": "desc"}, map[string]string{"event.id": "desc"}}, "query": map[string]any{"bool": map[string]any{"filter": filter}}}
	if len(in.After) > 0 {
		body["search_after"] = in.After
	}
	b, _ := json.Marshal(body)
	var out struct {
		Hits struct {
			Total struct{ Value int }
			Hits  []struct {
				Source json.RawMessage `json:"_source"`
				Sort   []any
			}
		}
	}
	code, err := s.osCall(c, "POST", "/logs-*/_search?ignore_unavailable=true&allow_no_indices=true", bytes.NewReader(b), &out)
	if code == 400 {
		return nil, p.BadRequest("Arama ifadesi anlaşılamadı")
	} else if err != nil {
		s.Log.ErrorContext(c, "log araması başarısız", "err", err)
		return nil, p.Unavailable("Log deposuna ulaşılamıyor")
	}
	data := []json.RawMessage{}
	var next []any
	for _, h := range out.Hits.Hits {
		data, next = append(data, h.Source), h.Sort
	}
	return map[string]any{"data": data, "total": out.Hits.Total.Value, "search_after": next}, nil
}
