// Package node: şube dağıtım sunucusu. İçeriği merkezden bir kez indirir, cihazlara yerel ağdan sunar;
// şubedeki izleme kontrollerini de yürütür.
package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/kurum/lms/internal/agent"
	"github.com/kurum/lms/internal/pki"
	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/probe"
)

type Node struct {
	Dir      string // kimlik, sayaçlar ve önbellek
	Quota    int64
	LanURL   string
	Log      *slog.Logger
	Interval time.Duration

	cl     *agent.Client
	key    []byte
	id     *agent.Identity
	mu     sync.Mutex
	flight map[string]*call
	stats  struct {
		Fetched int64 `json:"fetched_bytes"`
		Served  int64 `json:"served_bytes"`
	}
	bps int64
}

type call struct {
	done chan struct{}
	err  error
}

func New(dir, lanURL string, quota int64, log *slog.Logger) (*Node, error) {
	id, key, err := agent.LoadIdentity(dir)
	if err != nil {
		return nil, err
	}
	if id.Kind != pki.KindNode {
		return nil, errors.New("bu kimlik bir dağıtım sunucusuna ait değil; kayıt kodunu 'Şube içerik sunucusu' türünde üretin")
	}
	cl, err := agent.NewClient(id, key)
	if err != nil {
		return nil, err
	}
	n := &Node{Dir: dir, Quota: quota, LanURL: lanURL, Log: log, Interval: time.Minute, cl: cl, key: key, id: id, flight: map[string]*call{}}
	if b, err := os.ReadFile(filepath.Join(dir, "stats.json")); err == nil {
		_ = json.Unmarshal(b, &n.stats)
	}
	cl.Throttle = func(k int) {
		n.mu.Lock()
		n.stats.Fetched += int64(k)
		bps := n.bps
		n.mu.Unlock()
		if bps > 0 {
			time.Sleep(time.Duration(float64(k) / float64(bps) * float64(time.Second)))
		}
	}
	return n, os.MkdirAll(n.cache(), 0o700)
}

func (n *Node) cache() string { return filepath.Join(n.Dir, "content") }

// get, içeriğin yerelde olmasını sağlar. Aynı içeriği isteyen eşzamanlı cihazlar tek indirmeyi bekler.
func (n *Node) get(ctx context.Context, hash string) (string, error) {
	p := filepath.Join(n.cache(), hash)
	n.mu.Lock()
	if c, ok := n.flight[hash]; ok {
		n.mu.Unlock()
		select {
		case <-c.done:
			return p, c.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if _, err := os.Stat(p); err == nil { // önbelleğe yalnızca doğrulanmış dosya girer
		n.mu.Unlock()
		return p, nil
	}
	c := &call{done: make(chan struct{})}
	n.flight[hash] = c
	n.mu.Unlock()
	// İsteyen cihaz vazgeçse bile indirme sürer; diğerleri bekliyor olabilir.
	_, c.err = n.cl.Fetch(context.WithoutCancel(ctx), hash, n.cache())
	n.mu.Lock()
	delete(n.flight, hash)
	n.mu.Unlock()
	close(c.done)
	n.evict()
	return p, c.err
}

// evict, kota aşılınca en uzun süredir kullanılmayan içerikleri siler.
func (n *Node) evict() {
	es, err := os.ReadDir(n.cache())
	if err != nil {
		return
	}
	type f struct {
		name string
		size int64
		at   time.Time
	}
	var fs []f
	var total int64
	for _, e := range es {
		if i, err := e.Info(); err == nil && platform.IsSHA256(e.Name()) {
			fs = append(fs, f{e.Name(), i.Size(), i.ModTime()})
			total += i.Size()
		}
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].at.Before(fs[j].at) })
	for _, x := range fs {
		if n.Quota <= 0 || total <= n.Quota {
			return
		}
		n.mu.Lock()
		_, busy := n.flight[x.name]
		n.mu.Unlock()
		if !busy && os.Remove(filepath.Join(n.cache(), x.name)) == nil {
			total -= x.size
			n.Log.Info("önbellekten çıkarıldı", "hash", x.name, "bytes", x.size)
		}
	}
}

func (n *Node) size() (t int64) {
	es, _ := os.ReadDir(n.cache())
	for _, e := range es {
		if i, err := e.Info(); err == nil {
			t += i.Size()
		}
	}
	return
}

type counter struct {
	http.ResponseWriter
	n int64
}

func (c *counter) Write(b []byte) (int, error) {
	k, err := c.ResponseWriter.Write(b)
	c.n += int64(k)
	return k, err
}
func (c *counter) ReadFrom(r io.Reader) (int64, error) {
	k, err := io.Copy(struct{ io.Writer }{c.ResponseWriter}, r)
	c.n += k
	return k, err
}

func (n *Node) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "fetched_bytes": n.stats.Fetched, "served_bytes": n.stats.Served, "downloading": len(n.flight)})
	})
	mux.HandleFunc("GET /content/{hash}", func(w http.ResponseWriter, r *http.Request) {
		h := r.PathValue("hash")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "cihaz sertifikası gerekli", 401)
			return
		}
		if !platform.IsSHA256(h) {
			http.NotFound(w, r)
			return
		}
		p, err := n.get(r.Context(), h)
		if err != nil {
			n.Log.Warn("içerik sağlanamadı", "hash", h, "err", err)
			http.Error(w, "içerik merkezden alınamadı", 502) // cihaz merkeze yönelir
			return
		}
		f, err := os.Open(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		now := time.Now()
		_ = os.Chtimes(p, now, now) // LRU sırası
		c := &counter{ResponseWriter: w}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(c, r, "", time.Time{}, f)
		n.mu.Lock()
		n.stats.Served += c.n
		n.mu.Unlock()
	})
	return mux
}

// Listen, cihaz sertifikası isteyen yerel ağ sunucusunu açar.
func (n *Node) Listen(ctx context.Context, addr string) (net.Addr, error) {
	crt, err := tls.X509KeyPair([]byte(n.id.CertPEM), n.key)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AppendCertsFromPEM([]byte(n.id.CAPEM))
	ln, err := tls.Listen("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{crt}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: p})
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: n.Handler(), ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(n.Log.Handler(), slog.LevelDebug)}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr(), nil
}

// Sync, merkezin istediği içerikleri replikasyon penceresinde indirir ve durum raporu gönderir.
func (n *Node) Sync(ctx context.Context) error {
	var r struct {
		Start  string   `json:"window_start"`
		End    string   `json:"window_end"`
		Kbps   int64    `json:"bandwidth_kbps"`
		Hashes []string `json:"hashes"`
	}
	if err := n.cl.Do(ctx, "GET", "/node/replication", nil, &r); err != nil {
		return err
	}
	n.mu.Lock()
	n.bps = r.Kbps * 1000 / 8
	n.mu.Unlock()
	if (platform.Window{Start: r.Start, End: r.End}).Contains(time.Now()) {
		for _, h := range r.Hashes {
			if _, err := n.get(ctx, h); err != nil {
				n.Log.Warn("replikasyon başarısız", "hash", h, "err", err)
			}
		}
	}
	n.mu.Lock()
	st := n.stats
	n.mu.Unlock()
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(n.Dir, "stats.json"), b, 0o600); err != nil {
		return err
	}
	return n.cl.Do(ctx, "POST", "/node/report", map[string]any{"lan_url": n.LanURL, "cache_bytes": n.size(), "capacity_bytes": n.Quota, "fetched_bytes": st.Fetched, "served_bytes": st.Served}, nil)
}

func (n *Node) probes(ctx context.Context) error {
	var in struct {
		Checks []probe.Check `json:"checks"`
	}
	if err := n.cl.Do(ctx, "GET", "/node/probes", nil, &in); err != nil || len(in.Checks) == 0 {
		return err
	}
	res := make([]probe.Result, len(in.Checks))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i, c := range in.Checks {
		wg.Add(1)
		sem <- struct{}{}
		go func() { defer func() { <-sem; wg.Done() }(); res[i] = probe.Run(ctx, c) }()
	}
	wg.Wait()
	return n.cl.Do(ctx, "POST", "/node/probes", map[string]any{"results": res}, nil)
}

func (n *Node) Run(ctx context.Context, addr string) error {
	a, err := n.Listen(ctx, addr)
	if err != nil {
		return err
	}
	n.Log.Info("dağıtım sunucusu hazır", "addr", a.String(), "lan_url", n.LanURL)
	loop := func(d time.Duration, name string, f func(context.Context) error) {
		for {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				n.Log.Warn(name+" başarısız", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
		}
	}
	go loop(max(n.Interval/4, 15*time.Second), "şube izlemesi", n.probes)
	loop(n.Interval, "eşitleme", n.Sync)
	return nil
}

// EnrollBody, kayıt isteğinde bildirilen yerel adreslerdir.
func EnrollBody(lanURL string, hosts []string) map[string]any {
	return map[string]any{"lan_url": lanURL, "hosts": hosts, "os_info": map[string]string{"type": "linux", "version": "distribution-node"}, "serial_number": ""}
}
