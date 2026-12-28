// Package gateway: agent iletişim katmanı. mTLS zorunludur; kalıcı veri tutmaz.
package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/pki"
	p "github.com/kurum/lms/internal/platform"
)

var Service = p.Service{Name: "agent-gateway", NoDB: true, Init: initService}

const notifyChannel = "lms:notify"
const crlChannel = "lms:crl"

type svc struct {
	*p.App
	caCert   *x509.Certificate
	s3       *p.S3
	interval time.Duration

	mu      sync.RWMutex
	revoked map[string]bool
	crlExp  time.Time

	connMu sync.Mutex
	conns  map[string]map[*websocket.Conn]bool

	catMu sync.Mutex
	cat   map[string]catEntry
}

type catEntry struct {
	body json.RawMessage
	at   time.Time
}

type peer struct {
	id, kind, serial string
	notAfter         time.Time
}

func initService(ctx context.Context, a *p.App) error {
	if err := a.Cfg.Need("CA_CERT", "GATEWAY_CERT", "GATEWAY_KEY", "REDIS_URL", "KAFKA_BROKERS"); err != nil {
		return err
	}
	s := &svc{App: a, interval: a.Cfg.Dur("REFRESH_INTERVAL", 90*time.Minute), conns: map[string]map[*websocket.Conn]bool{}, cat: map[string]catEntry{}}
	var err error
	if s.caCert, err = pki.ParseCert([]byte(a.Cfg["CA_CERT"])); err != nil {
		return err
	}
	if s.s3, err = a.S3(); err != nil {
		return err
	}
	srvCert, err := tls.X509KeyPair([]byte(a.Cfg["GATEWAY_CERT"]), []byte(a.Cfg["GATEWAY_KEY"]))
	if err != nil {
		return fmt.Errorf("gateway sertifikası: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.caCert)
	mux := http.NewServeMux()
	s.routes(mux)
	ln, err := net.Listen("tcp", a.Cfg.Str("AGENT_LISTEN_ADDR", ":8443"))
	if err != nil {
		return err
	}
	outer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Real-IP") // agent kendi adresini beyan edemez
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: a.Middleware(outer), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 3 * time.Minute, ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelDebug),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}}
	// Otorite sertifikasını istemciye duyurmak yerine doğrulama yaprak sertifikada yapılır.
	a.Go(func(ctx context.Context) {
		go func() {
			<-ctx.Done()
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.closeAll()
			_ = srv.Shutdown(c)
		}()
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Log.Error("agent dinleyicisi durdu", "err", err)
		}
	})
	a.Go(s.refreshCRL)
	a.Go(s.subscribe)
	// CRL hiç alınamadıysa ya da süresi geçtiyse trafik kabul edilmez (fail-closed).
	a.Ready(func(context.Context) error {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.revoked == nil || time.Now().After(s.crlExp) {
			return errors.New("geçerli iptal listesi yok")
		}
		return nil
	})
	a.On(p.TopicCertRevoked, func(ctx context.Context, _ p.Querier, _ *p.Event) error {
		return a.Redis.Publish(ctx, crlChannel, "1").Err()
	})
	a.On(p.TopicNotify, func(ctx context.Context, _ p.Querier, e *p.Event) error {
		return a.Redis.Publish(ctx, notifyChannel, string(e.Data)).Err()
	})
	return nil
}

// ---- Sertifika iptal listesi ----

func (s *svc) loadCRL(ctx context.Context) error {
	var out struct {
		CRL []byte `json:"crl"`
	}
	if err := s.Call(ctx, "identity", "GET", "/internal/v1/crl", nil, &out); err != nil {
		return err
	}
	m, next, err := pki.VerifyCRL(out.CRL, s.caCert)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.revoked, s.crlExp = m, next
	s.mu.Unlock()
	s.Metrics.Set("crl_revoked_certificates", float64(len(m)))
	// Yeni iptal edilen cihazların açık WebSocket'leri de kapanır.
	s.connMu.Lock()
	for id, set := range s.conns {
		for c := range set {
			if sn := connSerial(c); sn != "" && m[sn] {
				go c.Close(websocket.StatusPolicyViolation, "sertifika iptal edildi")
			}
		}
		_ = id
	}
	s.connMu.Unlock()
	return nil
}

func (s *svc) refreshCRL(ctx context.Context) {
	every := s.Cfg.Dur("CRL_REFRESH", time.Hour)
	for {
		wait := every
		if err := s.loadCRL(ctx); err != nil && ctx.Err() == nil {
			s.Log.ErrorContext(ctx, "iptal listesi alınamadı", "err", err)
			wait = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *svc) check(pr peer) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.revoked == nil || time.Now().After(s.crlExp) {
		return p.Unavailable("İptal listesi hazır değil")
	}
	if s.revoked[pr.serial] {
		return p.Unauthorized("Cihaz sertifikası iptal edilmiş")
	}
	return nil
}

// ---- Rotalar ----

type agentHandler func(w http.ResponseWriter, r *http.Request, pr peer) (any, int, error)

func (s *svc) routes(mux *http.ServeMux) {
	write := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	handle := func(pattern string, limit int64, h agentHandler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			pr, err := s.peer(r)
			if err != nil {
				s.Metrics.Add("agent_rejected_total", 1)
				s.Fail(w, r, err)
				return
			}
			if !s.Limit(r.Context(), "dev:"+pr.id, s.Cfg.Int("AGENT_RATE_LIMIT", 60)) {
				s.Fail(w, r, p.TooMany())
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			v, code, err := h(w, r, pr)
			if err != nil {
				s.Fail(w, r, err)
			} else if code != 0 {
				write(w, code, v)
			}
		})
	}
	mux.HandleFunc("POST /agent/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		ip := p.ClientIP(r)
		if !s.Limit(r.Context(), "enroll:"+ip, s.Cfg.Int("ENROLL_RATE_LIMIT", 600)) {
			s.Fail(w, r, p.TooMany())
			return
		}
		var in map[string]any
		if err := decode(http.MaxBytesReader(w, r.Body, 64<<10), &in); err != nil {
			s.Fail(w, r, err)
			return
		}
		in["ip"] = ip
		out := map[string]any{}
		if err := s.Call(r.Context(), "endpoint-core", "POST", "/internal/v1/enroll", in, &out); err != nil {
			s.Fail(w, r, err)
			return
		}
		out["update_key"], out["lang"] = strings.TrimSpace(s.Cfg["AGENT_UPDATE_PUBLIC_KEY"]), s.Cfg.Str("LMS_LANG", "tr")
		write(w, 201, out)
	})
	mux.HandleFunc("GET /agent/v1/content/{hash}", s.content)
	handle("POST /agent/v1/refresh", 256<<10, s.refresh)
	handle("POST /agent/v1/inventory", 6<<20, s.publish(p.TopicInventoryReceived))
	handle("POST /agent/v1/scan-results", 4<<20, s.publish(p.TopicScanReceived))
	handle("POST /agent/v1/telemetry", 2<<20, s.publish(p.TopicTelemetry))
	pass := func(method, path string) agentHandler {
		return func(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
			var in json.RawMessage
			if r.Method == "POST" {
				if err := decode(r.Body, &in); err != nil {
					return nil, 0, err
				}
			}
			var out json.RawMessage
			err := s.Call(r.Context(), "endpoint-core", method, strings.NewReplacer("{device}", pr.id, "{task}", url.PathEscape(r.PathValue("id"))).Replace(path), in, &out)
			return out, 200, err
		}
	}
	handle("GET /agent/v1/policies", 0, pass("GET", "/internal/v1/devices/{device}/policies"))
	handle("GET /agent/v1/tasks/pending", 0, pass("GET", "/internal/v1/devices/{device}/tasks"))
	handle("POST /agent/v1/tasks/{id}/status", 1<<20, pass("POST", "/internal/v1/devices/{device}/tasks/{task}/status"))
	handle("GET /agent/v1/node/replication", 0, nodeOnly(pass("GET", "/internal/v1/nodes/{device}/replication")))
	handle("POST /agent/v1/node/report", 64<<10, nodeOnly(pass("POST", "/internal/v1/nodes/{device}/report")))
	handle("GET /agent/v1/node/probes", 0, nodeOnly(s.probes))
	handle("POST /agent/v1/node/probes", 1<<20, nodeOnly(s.probes))
	handle("GET /agent/v1/catalog", 0, s.catalog)
	handle("POST /agent/v1/content/token", 4<<10, s.contentToken)
	handle("POST /agent/v1/renew", 16<<10, func(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
		var in struct {
			CSR string `json:"csr_pem"`
		}
		if err := decode(r.Body, &in); err != nil {
			return nil, 0, err
		}
		var out json.RawMessage
		err := s.Call(r.Context(), "identity", "POST", "/internal/v1/certificates/renew", map[string]string{"device_id": pr.id, "serial": pr.serial, "csr_pem": in.CSR}, &out)
		return out, 200, err
	})
	handle("GET /agent/v1/ws", 0, s.ws)
	handle("GET /agent/v1/remote/{session}", 0, s.relay)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
}

func decode(r io.Reader, v any) error {
	if err := json.NewDecoder(r).Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return p.BadRequest("JSON gövdesi okunamadı")
	}
	return nil
}

// peer, mTLS ile doğrulanmış cihaz kimliğini çıkarır. Sertifikasız istek işlenmez.
func (s *svc) peer(r *http.Request) (peer, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return peer{}, p.Unauthorized("Cihaz sertifikası gerekli")
	}
	c := r.TLS.VerifiedChains[0][0]
	pr := peer{id: c.Subject.CommonName, serial: c.SerialNumber.Text(16), notAfter: c.NotAfter}
	if len(c.Subject.OrganizationalUnit) > 0 {
		pr.kind = c.Subject.OrganizationalUnit[0]
	}
	if !p.IsUUID(pr.id) || (pr.kind != pki.KindDevice && pr.kind != pki.KindNode) {
		return peer{}, p.Unauthorized("Sertifika bir cihaza ait değil")
	}
	return pr, s.check(pr)
}

func nodeOnly(h agentHandler) agentHandler {
	return func(w http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
		if pr.kind != pki.KindNode {
			return nil, 0, p.Forbidden("Yalnızca dağıtım sunucuları")
		}
		return h(w, r, pr)
	}
}

// NextPoll, cihaz kimliğinden türetilen sabit ±%20 sapmayla sonraki bağlantı süresini verir.
func NextPoll(id string, base time.Duration) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return time.Duration(float64(base) * (0.8 + 0.4*float64(h.Sum32()%10000)/10000))
}

func (s *svc) refresh(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
	var in map[string]any
	if err := decode(r.Body, &in); err != nil {
		return nil, 0, err
	}
	body := map[string]any{"ip": p.ClientIP(r)}
	for _, k := range []string{"agent_version", "last_policy_versions", "policy_states"} {
		if v, ok := in[k]; ok {
			body[k] = v
		}
	}
	out := map[string]any{}
	if err := s.Call(r.Context(), "endpoint-core", "POST", "/internal/v1/devices/"+pr.id+"/refresh", body, &out); err != nil {
		return nil, 0, err
	}
	next := NextPoll(pr.id, s.interval)
	out["next_poll_after_sec"] = int(next.Seconds())
	out["renew_certificate"] = time.Until(pr.notAfter) < s.Cfg.Dur("RENEW_BEFORE", 30*24*time.Hour)
	out["server_time"], out["lang"] = time.Now().UTC(), s.Cfg.Str("LMS_LANG", "tr")
	if v, ok := in["os_type"].(string); ok {
		if c, err := s.loadCatalog(r.Context(), v); err == nil {
			var h struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(c, &h)
			out["catalog_version"] = h.Version
		}
	}
	return out, 200, s.Publish(r.Context(), p.TopicHealth, pr.id, map[string]any{"device_id": pr.id, "last_seen_at": time.Now().UTC()})
}

// publish, yüklenen veriyi cihaz kimliğini sertifikadan ekleyerek olay hattına bırakır.
func (s *svc) publish(topic string) agentHandler {
	return func(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
		if pr.kind != pki.KindDevice {
			return nil, 0, p.Forbidden("Yalnızca cihazlar")
		}
		var in map[string]json.RawMessage
		if err := decode(r.Body, &in); err != nil {
			return nil, 0, err
		}
		in["device_id"], _ = json.Marshal(pr.id)
		return map[string]bool{"accepted": true}, 202, s.Publish(r.Context(), topic, pr.id, in)
	}
}

func (s *svc) loadCatalog(ctx context.Context, os string) (json.RawMessage, error) {
	switch os {
	case "windows", "macos", "linux":
	default:
		return nil, p.Invalid("os", "geçersiz")
	}
	s.catMu.Lock()
	defer s.catMu.Unlock()
	if e, ok := s.cat[os]; ok && time.Since(e.at) < s.Cfg.Dur("CATALOG_CACHE", time.Minute) {
		return e.body, nil
	}
	var out json.RawMessage
	if err := s.Call(ctx, "patch", "GET", "/internal/v1/catalog?os="+os, nil, &out); err != nil {
		return nil, err
	}
	s.cat[os] = catEntry{out, time.Now()}
	return out, nil
}

func (s *svc) catalog(_ http.ResponseWriter, r *http.Request, _ peer) (any, int, error) {
	c, err := s.loadCatalog(r.Context(), r.URL.Query().Get("os"))
	return c, 200, err
}

func (s *svc) contentToken(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
	var in struct {
		Hash string `json:"content_hash"`
	}
	if err := decode(r.Body, &in); err != nil {
		return nil, 0, err
	}
	if !p.IsSHA256(in.Hash) {
		return nil, 0, p.Invalid("content_hash", "SHA-256 olmalı")
	}
	var out struct {
		Node *struct{ URL string } `json:"distribution_node"`
	}
	if err := s.Call(r.Context(), "endpoint-core", "GET", "/internal/v1/devices/"+pr.id+"/content/"+in.Hash, nil, &out); err != nil {
		return nil, 0, err
	}
	res := map[string]any{"download_url": s.contentURL(in.Hash)}
	if out.Node != nil && pr.kind == pki.KindDevice {
		res["distribution_node_url"] = out.Node.URL
	}
	return res, 200, nil
}

// contentURL: S3_PUBLIC_ENDPOINT tanımlıysa cihaz doğrudan nesne deposundan (ya da CDN'den) indirir.
// Değilse içerik gateway üzerinden akar ve nesne deposu dışarı hiç açılmaz.
func (s *svc) contentURL(hash string) string {
	if s.Cfg["S3_PUBLIC_ENDPOINT"] != "" {
		return s.s3.PresignGet(p.ContentKey(hash), 15*time.Minute)
	}
	exp := strconv.FormatInt(time.Now().Add(15*time.Minute).Unix(), 10)
	return strings.TrimSuffix(s.Cfg.Str("AGENT_PUBLIC_URL", "https://agent.kurum.local"), "/") + "/agent/v1/content/" + hash + "?exp=" + exp + "&sig=" + s.contentSig(hash, exp)
}

func (s *svc) contentSig(hash, exp string) string {
	k, _ := p.DeriveKey(s.Cfg["SERVICE_KEY"], "content-url")
	h := hmac.New(sha256.New, k)
	h.Write([]byte(hash + "|" + exp))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *svc) content(w http.ResponseWriter, r *http.Request) {
	hash, exp := r.PathValue("hash"), r.URL.Query().Get("exp")
	t, _ := strconv.ParseInt(exp, 10, 64)
	if !p.IsSHA256(hash) || !hmac.Equal([]byte(s.contentSig(hash, exp)), []byte(r.URL.Query().Get("sig"))) || time.Now().Unix() > t {
		s.Fail(w, r, p.Forbidden("İndirme bağlantısı geçersiz ya da süresi dolmuş"))
		return
	}
	o, err := s.s3.Open(r.Context(), p.ContentKey(hash), r.Header.Get("Range"))
	if err != nil {
		s.Fail(w, r, p.Unavailable("İçerik deposuna ulaşılamıyor"))
		return
	}
	defer o.Body.Close()
	switch o.StatusCode {
	case 200, 206, 416:
	case 404:
		s.Fail(w, r, p.NotFound("İçerik"))
		return
	default:
		s.Fail(w, r, p.Unavailable("İçerik deposu yanıt vermedi"))
		return
	}
	for _, h := range []string{"Content-Length", "Content-Range", "Accept-Ranges"} {
		if v := o.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(o.StatusCode)
	n, _ := io.Copy(w, o.Body)
	s.Metrics.Add("content_bytes_total", float64(n))
}

// ---- WebSocket bildirim kanalı ----

var serials sync.Map // *websocket.Conn -> seri no

func connSerial(c *websocket.Conn) string { v, _ := serials.Load(c); s, _ := v.(string); return s }

func (s *svc) ws(w http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return nil, 0, nil // Accept yanıtı kendisi yazar
	}
	c.SetReadLimit(4 << 10)
	serials.Store(c, pr.serial)
	s.connMu.Lock()
	if s.conns[pr.id] == nil {
		s.conns[pr.id] = map[*websocket.Conn]bool{}
	}
	s.conns[pr.id][c] = true
	s.connMu.Unlock()
	s.Metrics.Set("agent_websockets", float64(s.count()))
	defer func() {
		s.connMu.Lock()
		delete(s.conns[pr.id], c)
		if len(s.conns[pr.id]) == 0 {
			delete(s.conns, pr.id)
		}
		s.connMu.Unlock()
		serials.Delete(c)
		s.Metrics.Set("agent_websockets", float64(s.count()))
		_ = c.CloseNow()
	}()
	ctx := c.CloseRead(context.WithoutCancel(r.Context())) // agent bu kanaldan komut gönderemez
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		_ = s.Redis.Set(ctx, "ws:"+pr.id, "1", 75*time.Second).Err()
		select {
		case <-ctx.Done():
			return nil, 0, nil
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(pctx)
			cancel()
			if err != nil {
				return nil, 0, nil
			}
		}
	}
}

func (s *svc) count() (n int) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for _, m := range s.conns {
		n += len(m)
	}
	return
}

func (s *svc) closeAll() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for _, m := range s.conns {
		for c := range m {
			go c.Close(websocket.StatusGoingAway, "sunucu yeniden başlıyor")
		}
	}
}

// subscribe, bildirimleri Redis pub/sub ile tüm gateway node'larından dinler.
func (s *svc) subscribe(ctx context.Context) {
	sub := s.Redis.Subscribe(ctx, notifyChannel, crlChannel)
	defer sub.Close()
	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case m, ok := <-ch:
			if !ok {
				return
			}
			if m.Channel == crlChannel {
				if err := s.loadCRL(ctx); err != nil {
					s.Log.ErrorContext(ctx, "iptal listesi alınamadı", "err", err)
				}
				continue
			}
			var n p.Notify
			if json.Unmarshal([]byte(m.Payload), &n) == nil {
				s.deliver(ctx, n)
			}
		}
	}
}

func (s *svc) deliver(ctx context.Context, n p.Notify) {
	b, _ := json.Marshal(map[string]any{"type": n.Type, "data": n.Data, "spread_sec": n.SpreadSec})
	var targets []*websocket.Conn
	s.connMu.Lock()
	for _, id := range n.DeviceIDs {
		for c := range s.conns[id] {
			targets = append(targets, c)
		}
	}
	s.connMu.Unlock()
	for _, c := range targets {
		go func() {
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if c.Write(wctx, websocket.MessageText, b) != nil {
				_ = c.CloseNow()
			}
		}()
	}
}

// relay, agent'ın uzak oturum bağlantısını remote servisine aktarır; cihaz kimliği sertifikadan gelir.
func (s *svc) relay(w http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
	id := r.PathValue("session")
	if !p.IsUUID(id) {
		return nil, 0, p.NotFound("Oturum")
	}
	u, err := url.Parse(s.ServiceURL("remote"))
	if err != nil {
		return nil, 0, err
	}
	tok, err := s.ServiceTokenFor("remote")
	if err != nil {
		return nil, 0, err
	}
	(&httputil.ReverseProxy{Rewrite: func(q *httputil.ProxyRequest) {
		q.SetURL(u)
		q.Out.URL.Path, q.Out.URL.RawQuery = "/internal/v1/relay/"+id, "device_id="+pr.id
		q.Out.Header.Set("Authorization", "Bearer "+tok)
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		s.Fail(w, r, p.Unavailable("Uzak oturum servisine ulaşılamıyor"))
	}}).ServeHTTP(w, r)
	return nil, 0, nil
}

// probes, dağıtım sunucusunun yalnızca kendi şubesindeki izleme kontrollerini almasını sağlar.
func (s *svc) probes(_ http.ResponseWriter, r *http.Request, pr peer) (any, int, error) {
	var site struct {
		ID string `json:"site_id"`
	}
	if err := s.Call(r.Context(), "endpoint-core", "GET", "/internal/v1/nodes/"+pr.id+"/site", nil, &site); err != nil {
		return nil, 0, err
	}
	var out json.RawMessage
	if r.Method == "GET" {
		err := s.Call(r.Context(), "monitoring", "GET", "/internal/v1/probes?site_id="+site.ID, nil, &out)
		return out, 200, err
	}
	var in struct {
		Results json.RawMessage `json:"results"`
	}
	if err := decode(r.Body, &in); err != nil {
		return nil, 0, err
	}
	err := s.Call(r.Context(), "monitoring", "POST", "/internal/v1/probes", map[string]any{"site_id": site.ID, "results": in.Results}, &out)
	return out, 200, err
}
