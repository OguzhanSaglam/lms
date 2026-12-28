// Package apigw: konsol ve yönetici API'sinin tek giriş noktası.
package apigw

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/klauspost/compress/gzhttp"
	p "github.com/kurum/lms/internal/platform"
	"github.com/twmb/franz-go/pkg/kgo"
)

var Service = p.Service{Name: "api-gateway", NoDB: true, Init: initService}

// Routes, /api/v1 altındaki ilk yol parçasını sahibi olan servise eşler. Listede olmayan yol dışarı açılmaz.
var Routes = map[string]string{
	"auth": "identity", "me": "identity", "users": "identity", "roles": "identity", "permissions": "identity", "enrollments": "identity", "sync-sources": "identity",
	"devices": "endpoint-core", "sites": "endpoint-core", "groups": "endpoint-core", "policies": "endpoint-core",
	"patches": "patch", "patch-scans": "patch", "patch-deployments": "patch", "patch-state": "patch", "patch-feeds": "patch",
	"packages": "software", "software-deployments": "software",
	"tickets": "itsm", "teams": "itsm", "technicians": "itsm", "sla": "itsm", "catalog": "itsm", "approvals": "itsm", "automation-rules": "itsm",
	"assets": "asset", "licenses": "asset", "monitoring": "monitoring", "siem": "siem",
	"vulnerabilities": "vulnerability", "device-vulnerabilities": "vulnerability", "edr": "edr", "dlp": "dlp", "mdm": "mdm", "dex": "dex",
	"pam": "pam", "remote": "remote", "reports": "reporting", "report-definitions": "reporting", "report-runs": "reporting",
	"audit-events": "audit", "notification-channels": "notification", "notifications": "notification",
}

// public, kimliğini kendi yöntemiyle doğrulayan uçlardır (giriş, kaynak anahtarı, mobil cihaz anahtarı).
var public = map[string]bool{"auth": true, "siem/ingest": true, "mdm/checkin": true, "dex/survey-responses": true}

// mobile, telefonların ve Google'ın geri dönüşünün kullandığı uçlardır; kimliği mdm servisi doğrular.
func mobile(r *http.Request) bool {
	x, ok := strings.CutPrefix(r.URL.Path, "/api/v1/mdm/")
	return ok && ((r.Method == "GET" && (strings.HasPrefix(x, "apple/enroll/") || x == "apple/scep" || x == "android/callback")) || (r.Method == "POST" && x == "apple/scep") || (r.Method == "PUT" && (x == "apple/checkin" || x == "apple/server")))
}

type svc struct {
	*p.App
	proxies map[string]*httputil.ReverseProxy
	trusted []*net.IPNet
	mu      sync.Mutex
	subs    map[chan string]bool
	tlsAddr string
}

func initService(_ context.Context, a *p.App) error {
	if err := a.Cfg.Need("KAFKA_BROKERS", "REDIS_URL"); err != nil {
		return err
	}
	s := &svc{App: a, proxies: map[string]*httputil.ReverseProxy{}, subs: map[chan string]bool{}}
	for _, c := range strings.Split(a.Cfg.Str("TRUSTED_PROXIES", ""), ",") {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			s.trusted = append(s.trusted, n)
		}
	}
	for _, name := range Routes {
		if s.proxies[name] != nil {
			continue
		}
		u, err := url.Parse(a.ServiceURL(name))
		if err != nil {
			return err
		}
		s.proxies[name] = &httputil.ReverseProxy{Transport: a.HTTP.Transport, FlushInterval: 100 * time.Millisecond, Rewrite: func(q *httputil.ProxyRequest) {
			q.SetURL(u)
			q.Out.Host = q.In.Host // WebSocket Origin denetimi arka serviste de geçerli kalsın
			q.Out.Header.Del("X-Forwarded-For")
			q.Out.Header.Set("X-Real-IP", s.clientIP(q.In))
			q.Out.Header.Set("X-Correlation-ID", p.CorrelationID(q.In.Context()))
		}, ModifyResponse: func(r *http.Response) error { // aynı başlık iki kez gitmesin
			r.Header.Del("X-Correlation-ID")
			r.Header.Del("X-Content-Type-Options")
			return nil
		}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				a.Log.ErrorContext(r.Context(), "servise ulaşılamadı", "target", name, "err", err)
			}
			a.Fail(w, r, p.Unavailable("Bu bölüm şu anda yanıt vermiyor"))
		}}
	}
	gz, err := gzhttp.NewWrapper(gzhttp.MinSize(1400))
	if err != nil {
		return err
	}
	api := gz(http.HandlerFunc(s.api))
	a.Mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			s.api(w, r)
			return
		}
		api.ServeHTTP(w, r)
	})
	a.Mux.HandleFunc("GET /api/v1/ws", s.ws)
	a.Mux.Handle("/", gz(http.HandlerFunc(s.console)))
	a.Go(s.feed)
	return s.serveTLS()
}

// serveTLS, TLS_CERT ve TLS_KEY verilmişse konsolu doğrudan HTTPS ile sunar. Kubernetes'te bu işi ingress yapar.
func (s *svc) serveTLS() error {
	if s.Cfg["TLS_CERT"] == "" {
		return nil
	}
	crt, err := tls.X509KeyPair([]byte(s.Cfg["TLS_CERT"]), []byte(s.Cfg["TLS_KEY"]))
	if err != nil {
		return fmt.Errorf("TLS_CERT/TLS_KEY: %w", err)
	}
	ln, err := tls.Listen("tcp", s.Cfg.Str("TLS_LISTEN_ADDR", ":8443"), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{crt}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	s.tlsAddr = ln.Addr().String()
	s.Go(func(ctx context.Context) {
		srv := &http.Server{Handler: s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			s.Mux.ServeHTTP(w, r)
		})), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug)}
		go func() { <-ctx.Done(); _ = srv.Close() }()
		s.Log.Info("konsol HTTPS ile hazır", "addr", s.tlsAddr)
		if err := srv.Serve(ln); err != nil && ctx.Err() == nil {
			s.Log.Error("HTTPS sunucusu durdu", "err", err)
		}
	})
	return nil
}

func (s *svc) clientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	for _, n := range s.trusted {
		if ip != nil && n.Contains(ip) { // başlığa yalnızca bilinen yük dengeleyiciden gelirse güvenilir
			parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
			if x := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); x != nil {
				return x.String()
			}
		}
	}
	return host
}

func (s *svc) api(w http.ResponseWriter, r *http.Request) {
	seg, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	px := s.proxies[Routes[seg]]
	if px == nil || path.Clean(r.URL.Path) != strings.TrimSuffix(r.URL.Path, "/") {
		s.Fail(w, r, p.NotFound("Uç nokta"))
		return
	}
	key, limit := "ip:"+s.clientIP(r), s.Cfg.Int("PUBLIC_RATE_LIMIT", 120)
	if r.URL.Path == "/api/v1/siem/ingest" { // toplayıcı saniyede çok istek gönderir; anahtarını siem servisi doğrular
		key, limit = "ingest:"+s.clientIP(r), s.Cfg.Int("SIEM_INGEST_RATE_LIMIT", 60000)
	}
	if mobile(r) { // bir şubedeki bütün telefonlar aynı adresten gelir
		key, limit = "mobile:"+s.clientIP(r), s.Cfg.Int("MDM_RATE_LIMIT", 6000)
	}
	// Uzak oturum WebSocket'i kimliğini ilk mesajda verir; remote servisi doğrular.
	if !public[seg] && !public[strings.TrimPrefix(r.URL.Path, "/api/v1/")] && !mobile(r) && r.Header.Get("Upgrade") == "" {
		pr, _, err := s.Auth.Verify(r.Context(), p.Bearer(r))
		if err != nil {
			s.Fail(w, r, err)
			return
		}
		key, limit = "user:"+pr.ID, s.Cfg.Int("ADMIN_RATE_LIMIT", 300)
	}
	if !s.Limit(r.Context(), key, limit) {
		s.Fail(w, r, p.TooMany())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	px.ServeHTTP(w, r)
}

const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

// console, derlenmiş arayüzü sunar.
func (s *svc) console(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	dir := s.Cfg.Str("CONSOLE_DIR", "/console")
	root, err := os.OpenRoot(dir)
	if err != nil {
		http.Error(w, "konsol dosyaları bulunamadı", 503)
		return
	}
	defer root.Close()
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name == "" || !strings.HasPrefix(name, "assets/") {
		name = "index.html"
		h.Set("Cache-Control", "no-cache")
	} else {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	f, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// feed, olay konularını grupsuz okur; her gateway kopyası kendi konsol bağlantılarını besler.
func (s *svc) feed(ctx context.Context) {
	var topics []string
	for _, t := range p.AllTopics {
		if !strings.HasPrefix(t, "log.") && t != p.TopicHealth && t != p.TopicTelemetry {
			topics = append(topics, t)
		}
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(s.Cfg["KAFKA_BROKERS"], ",")...), kgo.ConsumeTopics(topics...), kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()), kgo.FetchMaxWait(time.Second))
	if err != nil {
		s.Log.Error("olay akışı açılamadı", "err", err)
		return
	}
	defer cl.Close()
	for ctx.Err() == nil {
		seen := map[string]bool{}
		cl.PollFetches(ctx).EachRecord(func(r *kgo.Record) { seen[r.Topic] = true })
		s.mu.Lock()
		for t := range seen {
			for ch := range s.subs {
				select {
				case ch <- t:
				default: // yavaş istemci: konsol zaten yeniden yükler
				}
			}
		}
		s.mu.Unlock()
	}
}

// ws, konsola yalnızca "hangi konu değişti" bilgisini gönderir; veri yetki denetimli API'den alınır.
func (s *svc) ws(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil) // Origin denetimi varsayılan olarak açıktır
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)
	actx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	_, b, err := c.Read(actx)
	cancel()
	var in struct{ Token string }
	if err != nil || json.Unmarshal(b, &in) != nil {
		return
	}
	_, exp, err := s.Auth.Verify(r.Context(), in.Token)
	if err != nil {
		_ = c.Close(websocket.StatusPolicyViolation, "oturum geçersiz")
		return
	}
	ch := make(chan string, 64)
	s.mu.Lock()
	s.subs[ch] = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.subs, ch); s.mu.Unlock() }()
	ctx, stop := context.WithDeadline(c.CloseRead(r.Context()), exp) // token bitince istemci yenisiyle bağlanır
	defer stop()
	send := func(t string) bool {
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		m, _ := json.Marshal(map[string]string{"type": t})
		return c.Write(wctx, websocket.MessageText, m) == nil
	}
	if !send("ready") {
		return
	}
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = c.Close(websocket.StatusNormalClosure, "")
			return
		case t := <-ch:
			if !send(t) {
				return
			}
		case <-ping.C:
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}
