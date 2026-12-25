// Package devstack, geliştirme ve uçtan uca testler için bütün servisleri tek süreçte ayağa kaldırır.
// PostgreSQL ve Redis gerçektir; Kafka yerine franz-go'nun protokol uyumlu broker'ı, S3 yerine diskteki
// küçük bir sunucu kullanılır. Üretimde kullanılmaz.
package devstack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/setup"
	"github.com/kurum/lms/internal/svc"
	"github.com/twmb/franz-go/pkg/kfake"
)

type Options struct {
	PG      string // yönetici bağlantısı, ör. postgres://postgres:pw@127.0.0.1:5432/postgres
	Redis   string // redis://127.0.0.1:6379/0
	Dir     string // anahtarlar, S3 nesneleri ve loglar
	Prefix  string // veritabanı ad öneki
	Host    string // dinleme adresi
	APIPort int    // 0: rastgele
	GWPort  int
	Extra   map[string]string
	Only    []string
	Log     io.Writer
	Console string
}

type Stack struct {
	API, Gateway string
	Dir          string
	Apps         map[string]*platform.App
	S3           *S3Server
	stop         func()
	Cfg          platform.Config
}

func (s *Stack) Close() { s.stop() }

func dbName(prefix, n string) string { return prefix + strings.ReplaceAll(n, "-", "_") }

func Start(ctx context.Context, o Options) (*Stack, error) {
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	keys := filepath.Join(o.Dir, "secrets")
	if _, err := os.Stat(filepath.Join(keys, "ca.pem")); err != nil {
		if err := setup.Init(keys, io.Discard); err != nil {
			return nil, err
		}
	}
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(keys, n)); return string(b) }
	cfg := platform.Config{}
	for _, l := range strings.Split(read("app.env")+read("identity.env")+read("pam.env"), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			cfg[k] = v
		}
	}
	kf, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.DefaultNumPartitions(3))
	if err != nil {
		return nil, err
	}
	s3 := &S3Server{Dir: filepath.Join(o.Dir, "s3")}
	s3ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() { _ = http.Serve(s3ln, s3) }()
	base := cfg.With("KAFKA_BROKERS", strings.Join(kf.ListenAddrs(), ","), "KAFKA_PARTITIONS", "3", "REDIS_URL", o.Redis, "S3_ENDPOINT", "http://"+s3ln.Addr().String(), "S3_ACCESS_KEY", "dev", "S3_SECRET_KEY", "dev-secret",
		"CA_CERT", read("ca.pem"), "CA_KEY", read("ca-key.pem"), "GATEWAY_CERT", read("gateway.pem"), "GATEWAY_KEY", read("gateway-key.pem"), "TLS_CERT", read("console.pem"), "TLS_KEY", read("console-key.pem"), "TLS_LISTEN_ADDR", "127.0.0.1:0", "DB_MAX_CONNS", "6", "CONSOLE_DIR", o.Console, "LOG_LEVEL", "info")
	for k, v := range o.Extra {
		base[k] = v
	}
	admin, err := pgx.Connect(ctx, o.PG)
	if err != nil {
		return nil, err
	}
	defer admin.Close(ctx)
	names := o.Only
	if names == nil {
		for n := range svc.All {
			names = append(names, n)
		}
	}
	lns := map[string]net.Listener{}
	for _, n := range names {
		port := 0
		host := "127.0.0.1"
		if n == "api-gateway" {
			port, host = o.APIPort, o.Host
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			return nil, err
		}
		lns[n] = ln
		_, p, _ := net.SplitHostPort(ln.Addr().String())
		base[strings.ToUpper(strings.ReplaceAll(n, "-", "_"))+"_URL"] = "http://127.0.0.1:" + p
	}
	gwl, err := net.Listen("tcp", fmt.Sprintf("%s:%d", o.Host, o.GWPort))
	if err != nil {
		return nil, err
	}
	gwAddr := gwl.Addr().String()
	gwl.Close()
	_, gwPort, _ := net.SplitHostPort(gwAddr)
	base["AGENT_LISTEN_ADDR"] = gwAddr
	base["AGENT_PUBLIC_URL"] = "https://localhost:" + gwPort
	base["PUBLIC_URL"] = base["API_GATEWAY_URL"]
	pgu, err := url.Parse(o.PG)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(ctx)
	st := &Stack{API: base["API_GATEWAY_URL"], Gateway: "https://localhost:" + gwPort, Dir: o.Dir, Apps: map[string]*platform.App{}, S3: s3, Cfg: base}
	var wg sync.WaitGroup
	st.stop = func() { cancel(); wg.Wait(); s3ln.Close(); kf.Close() }
	logw := &syncWriter{w: o.Log}
	for _, n := range append([]string{"identity"}, names...) {
		if st.Apps[n] != nil || lns[n] == nil {
			continue
		}
		c := base.With()
		if !svc.All[n].NoDB {
			db := dbName(o.Prefix, n)
			if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{db}.Sanitize()); err != nil && !strings.Contains(err.Error(), "already exists") {
				st.stop()
				return nil, err
			}
			u := *pgu
			u.Path = "/" + db
			c["DATABASE_URL"] = u.String()
		}
		a, err := platform.New(rctx, svc.All[n], c, logw)
		if err != nil {
			st.stop()
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		st.Apps[n] = a
		wg.Add(1)
		go func() { defer wg.Done(); _ = a.Serve(rctx, lns[n]) }()
	}
	deadline := time.Now().Add(60 * time.Second)
	for n, ln := range lns {
		for {
			r, err := http.Get("http://127.0.0.1:" + portOf(ln) + "/readyz")
			if err == nil {
				r.Body.Close()
				if r.StatusCode == 200 {
					break
				}
			}
			if time.Now().After(deadline) {
				st.stop()
				return nil, fmt.Errorf("%s hazır olmadı", n)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return st, nil
}

func portOf(ln net.Listener) string { _, p, _ := net.SplitHostPort(ln.Addr().String()); return p }

// DropDatabases, test sonrasında önekli veritabanlarını siler.
func DropDatabases(ctx context.Context, pg, prefix string) error {
	c, err := pgx.Connect(ctx, pg)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	for n, s := range svc.All {
		if !s.NoDB {
			if _, err := c.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName(prefix, n)}.Sanitize()+" WITH (FORCE)"); err != nil {
				return err
			}
		}
	}
	return nil
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// S3Server, testlerde kullanılan disk tabanlı küçük S3 sunucusudur. Gövde hash'ini ve presigned süresini denetler.
type S3Server struct {
	Dir    string
	mu     sync.Mutex
	Gets   map[string]int // nesne başına indirme sayısı (WAN akışı ölçümü)
	Tamper func(key string, b []byte) []byte
}

func (s *S3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if q := r.URL.Query(); r.Header.Get("Authorization") == "" {
		t, err := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
		ttl, _ := time.ParseDuration(q.Get("X-Amz-Expires") + "s")
		if err != nil || q.Get("X-Amz-Signature") == "" || time.Since(t) > ttl {
			http.Error(w, "AccessDenied", 403)
			return
		}
	}
	key := strings.TrimPrefix(r.URL.Path, "/")
	f := filepath.Join(s.Dir, url.PathEscape(key))
	switch r.Method {
	case "PUT":
		if !strings.Contains(key, "/") {
			_ = os.MkdirAll(s.Dir, 0o755)
			_ = os.WriteFile(f+".bucket", nil, 0o644)
			return
		}
		b, _ := io.ReadAll(r.Body)
		h := sha256.Sum256(b)
		if want := r.Header.Get("X-Amz-Content-Sha256"); want != "UNSIGNED-PAYLOAD" && want != hex.EncodeToString(h[:]) {
			http.Error(w, "XAmzContentSHA256Mismatch", 400)
			return
		}
		if err := os.WriteFile(f, b, 0o644); err != nil {
			http.Error(w, err.Error(), 500)
		}
	case "GET", "HEAD":
		if !strings.Contains(key, "/") {
			if _, err := os.Stat(f + ".bucket"); err != nil {
				w.WriteHeader(404)
			}
			return
		}
		b, err := os.ReadFile(f)
		if err != nil {
			http.Error(w, "NoSuchKey", 404)
			return
		}
		s.mu.Lock()
		if s.Gets == nil {
			s.Gets = map[string]int{}
		}
		s.Gets[key]++
		if s.Tamper != nil {
			b = s.Tamper(key, b)
		}
		s.mu.Unlock()
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	case "DELETE":
		_ = os.Remove(f)
		w.WriteHeader(204)
	}
}

func (s *S3Server) Count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Gets["lms-content/"+key]
}

func (s *S3Server) SetTamper(f func(string, []byte) []byte) { s.mu.Lock(); s.Tamper = f; s.mu.Unlock() }
