package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Service, çalıştırılabilir bir LMS servisinin tanımıdır.
type Service struct {
	Name       string
	Migrations fs.FS // nil: servis veritabanı kullanmaz
	NoDB       bool
	Init       func(ctx context.Context, a *App) error
}

// App, çalışan servis örneğidir.
type App struct {
	Name    string
	Cfg     Config
	Log     *slog.Logger
	DB      *pgxpool.Pool
	Redis   *redis.Client
	Kafka   *kgo.Client
	Mux     *http.ServeMux
	Auth    *Verifier
	Metrics *Metrics
	HTTP    *http.Client

	serviceKey []byte
	kick       chan struct{}
	handlers   map[string]eventHandler
	background []func(ctx context.Context)
	ready      []func(ctx context.Context) error
	onStop     []func()
	limiter    *localLimiter
}

type corrHandler struct{ slog.Handler }

func (h corrHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := CorrelationID(ctx); id != "" {
		r.AddAttrs(slog.String("correlation_id", id))
	}
	return h.Handler.Handle(ctx, r)
}
func (h corrHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return corrHandler{h.Handler.WithAttrs(a)}
}
func (h corrHandler) WithGroup(n string) slog.Handler { return corrHandler{h.Handler.WithGroup(n)} }

func NewLogger(w io.Writer, level, service string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(corrHandler{slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})}).With("service", service)
}

// Ready, /readyz kontrolüne ek koşul ekler.
func (a *App) Ready(f func(ctx context.Context) error) { a.ready = append(a.ready, f) }

// Go, servis yaşam döngüsüne bağlı arka plan işi ekler.
func (a *App) Go(f func(ctx context.Context)) { a.background = append(a.background, f) }

// OnStop, kapanışta (HTTP durduktan sonra) çalışacak temizlik ekler.
func (a *App) OnStop(f func()) { a.onStop = append(a.onStop, f) }

// Every, periyodik işi tüm replica'lar arasında aynı anda tek kopya çalıştırır.
func (a *App) Every(name string, d time.Duration, f func(ctx context.Context) error) {
	a.Go(func(ctx context.Context) {
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			if err := a.exclusive(ctx, name, f); err != nil && ctx.Err() == nil {
				a.Log.ErrorContext(ctx, "zamanlanmış iş başarısız", "job", name, "err", err)
				a.Metrics.Add("job_failures_total", 1, "job", name)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
}

func (a *App) exclusive(ctx context.Context, name string, f func(ctx context.Context) error) error {
	ctx = WithCorrelation(ctx, NewID())
	conn, err := a.DB.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	var ok bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockID("job:"+name)).Scan(&ok); err != nil || !ok {
		return err
	}
	defer conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", lockID("job:"+name))
	defer a.Kick()
	return f(ctx)
}

// Tx, fonksiyonu tek transaction içinde çalıştırır ve bekleyen olayları iletir.
func (a *App) Tx(ctx context.Context, f func(tx pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, a.DB, f)
	if err == nil {
		a.Kick()
	}
	return err
}

// ServiceURL, başka bir servisin adresini <AD>_URL ayarından ya da küme DNS'inden bulur.
func (a *App) ServiceURL(name string) string {
	key := strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_URL"
	return strings.TrimSuffix(a.Cfg.Str(key, "http://"+name+":8080"), "/")
}

// Call, iç servis çağrısı yapar. Karşı tarafın Problem yanıtı aynen hata olarak döner.
func (a *App) Call(ctx context.Context, svc, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.ServiceURL(svc)+path, body)
	if err != nil {
		return err
	}
	tok, err := ServiceToken(a.serviceKey, a.Name, svc)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Correlation-ID", CorrelationID(ctx))
	resp, err := a.HTTP.Do(req)
	if err != nil {
		a.Log.ErrorContext(ctx, "iç servis çağrısı başarısız", "target", svc, "path", path, "err", err)
		return Unavailable(svc + " servisine ulaşılamıyor")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var p Problem
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p) != nil || p.Status == 0 {
			return Unavailable(svc + " servisi hata döndürdü")
		}
		if p.Status == 401 || p.Status >= 500 {
			return Unavailable(svc + " servisi isteği işleyemedi")
		}
		return &p
	}
	if out == nil || resp.StatusCode == 204 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type failedQuerier struct{ err error }

func (f failedQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, f.err
}
func (f failedQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, f.err }
func (f failedQuerier) QueryRow(context.Context, string, ...any) pgx.Row        { return failedRow(f) }

type failedRow struct{ err error }

func (f failedRow) Scan(...any) error { return f.err }

// ---- İstek sınırlama ----

type localLimiter struct {
	mu   sync.Mutex
	hits map[string]int
	win  int64
}

// Limit, dakikalık pencerede istek sayar. Redis varsa sınır tüm replica'larda ortaktır;
// Redis erişilemezse replica başına yerel sayaçla korunmaya devam edilir.
func (a *App) Limit(ctx context.Context, key string, perMin int) bool {
	win := time.Now().Unix() / 60
	if a.Redis != nil {
		k := fmt.Sprintf("rl:%s:%d", key, win)
		var n *redis.IntCmd
		if _, err := a.Redis.Pipelined(ctx, func(p redis.Pipeliner) error {
			n = p.Incr(ctx, k)
			p.Expire(ctx, k, 2*time.Minute)
			return nil
		}); err == nil {
			return n.Val() <= int64(perMin)
		}
	}
	l := a.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.win != win {
		l.win, l.hits = win, map[string]int{}
	}
	l.hits[key]++
	return l.hits[key] <= perMin
}

// ---- Yaşam döngüsü ----

// New, bağımlılıklara bağlanır, migration'ları uygular ve servisin Init'ini çalıştırır.
func New(ctx context.Context, s Service, cfg Config, logw io.Writer) (*App, error) {
	if logw == nil {
		logw = os.Stdout
	}
	cfg = cfg.Connections(s.Name)
	a := &App{
		Name: s.Name, Cfg: cfg, Log: NewLogger(logw, cfg.Str("LOG_LEVEL", "info"), s.Name),
		Mux: http.NewServeMux(), Metrics: NewMetrics(), kick: make(chan struct{}, 1),
		handlers: map[string]eventHandler{}, limiter: &localLimiter{hits: map[string]int{}},
		HTTP: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 64, IdleConnTimeout: 90 * time.Second,
			DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second}},
	}
	fail := func(err error) (*App, error) { a.close(); return nil, err }
	var err error
	if a.serviceKey, err = checkServiceKey(cfg); err != nil {
		return nil, err
	}
	a.Auth = &Verifier{URL: a.ServiceURL("identity"), Client: a.HTTP}
	if !s.NoDB {
		if err := cfg.Need("DATABASE_URL"); err != nil {
			return nil, err
		}
		if a.DB, err = OpenDB(ctx, cfg["DATABASE_URL"], cfg.Int("DB_MAX_CONNS", 20)); err != nil {
			return nil, err
		}
		if err := Migrate(ctx, a.DB, s.Migrations); err != nil {
			return fail(err)
		}
	}
	if u := cfg["REDIS_URL"]; u != "" {
		opt, err := redis.ParseURL(u)
		if err != nil {
			return fail(fmt.Errorf("REDIS_URL geçersiz: %w", err))
		}
		a.Redis = redis.NewClient(opt)
		a.Auth.Revoked = a.sessionRevoked
		a.Ready(func(ctx context.Context) error { return a.Redis.Ping(ctx).Err() })
	}
	if b := cfg["KAFKA_BROKERS"]; b != "" {
		if err := a.openKafka(ctx, strings.Split(b, ",")); err != nil {
			return fail(err)
		}
	}
	a.Mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	a.Mux.HandleFunc("GET /readyz", a.readyz)
	a.Mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		a.Metrics.Write(w)
	})
	if s.Init != nil {
		if err := s.Init(ctx, a); err != nil {
			return fail(err)
		}
	}
	return a, nil
}

func (a *App) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var errs []error
	if a.DB != nil {
		errs = append(errs, a.DB.Ping(ctx))
	}
	if a.Kafka != nil {
		errs = append(errs, a.Kafka.Ping(ctx))
	}
	for _, f := range a.ready {
		errs = append(errs, f(ctx))
	}
	if err := errors.Join(errs...); err != nil {
		a.Log.WarnContext(ctx, "hazır değil", "err", err)
		http.Error(w, "not ready", 503)
		return
	}
	_, _ = io.WriteString(w, "ready")
}

func (a *App) close() {
	for _, f := range a.onStop {
		f()
	}
	if a.Kafka != nil {
		a.Kafka.Close()
	}
	if a.Redis != nil {
		_ = a.Redis.Close()
	}
	if a.DB != nil {
		a.DB.Close()
	}
}

// Start arka plan işlerini başlatır; dönen fonksiyon hepsinin bitmesini bekler.
func (a *App) start(ctx context.Context) (wait func()) {
	var wg sync.WaitGroup
	run := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	if a.DB != nil {
		if a.Kafka != nil {
			run(a.relay)
		}
		run(a.housekeep)
	}
	if len(a.handlers) > 0 && a.Kafka != nil {
		run(a.consume)
	}
	for _, f := range a.background {
		run(f)
	}
	return wg.Wait
}

// Serve, HTTP sunucusunu verilen dinleyicide çalıştırır; ctx bitince düzgün kapanır.
func (a *App) Serve(ctx context.Context, ln net.Listener) error {
	bg, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	wait := a.start(bg)
	srv := &http.Server{Handler: a.Middleware(a.Mux), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(a.Log.Handler(), slog.LevelWarn)}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	a.Log.Info("servis hazır", "addr", ln.Addr().String())
	var err error
	select {
	case <-ctx.Done():
		sctx, c := context.WithTimeout(context.Background(), 20*time.Second)
		defer c()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	case err = <-errc:
	}
	cancel()
	wait()
	a.close()
	a.Log.Info("servis durdu")
	return err
}

// Run, servisi LISTEN_ADDR üzerinde sonuna kadar çalıştırır.
func Run(ctx context.Context, s Service, cfg Config) error {
	a, err := New(ctx, s, cfg, nil)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Str("LISTEN_ADDR", ":8080"))
	if err != nil {
		a.close()
		return err
	}
	return a.Serve(ctx, ln)
}

// housekeep, süresi geçmiş ortak kayıtları temizler.
func (a *App) housekeep(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, q := range []string{
				"DELETE FROM processed_events WHERE processed_at < now() - interval '14 days'",
				"DELETE FROM idempotency_keys WHERE created_at < now() - interval '48 hours'"} {
				if _, err := a.DB.Exec(ctx, q); err != nil && ctx.Err() == nil {
					a.Log.ErrorContext(ctx, "temizlik başarısız", "err", err)
				}
			}
		}
	}
}
