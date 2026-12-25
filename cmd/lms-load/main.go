// lms-load: yük üreteci. Çok sayıda sahte cihazı gerçek protokolle (mTLS, kayıt, yenileme, envanter, tarama, görev)
// ya da sahte log akışını çalıştırır ve gecikme dağılımını yazar. Yalnızca test ortamına karşı kullanın.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/agent"
)

type stats struct {
	mu  sync.Mutex
	lat map[string][]float64
	err map[string]int
}

func (s *stats) time(name string, f func() error) error {
	t := time.Now()
	err := f()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.err[name+": "+err.Error()]++
		return err
	}
	s.lat[name] = append(s.lat[name], float64(time.Since(t).Microseconds())/1000)
	return nil
}

func (s *stats) print() {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Printf("%-14s %8s %9s %9s %9s %9s\n", "istek", "adet", "p50 ms", "p95 ms", "p99 ms", "en çok")
	for _, k := range slices.Sorted(func(y func(string) bool) {
		for k := range s.lat {
			if !y(k) {
				return
			}
		}
	}) {
		v := s.lat[k]
		slices.Sort(v)
		q := func(p float64) float64 { return v[min(len(v)-1, int(p*float64(len(v))))] }
		fmt.Printf("%-14s %8d %9.1f %9.1f %9.1f %9.1f\n", k, len(v), q(.5), q(.95), q(.99), v[len(v)-1])
	}
	for k, n := range s.err {
		fmt.Printf("hata %6d  %.160s\n", n, k)
	}
}

func main() {
	gw := flag.String("gateway", "https://localhost:8443", "agent-gateway adresi")
	ca := flag.String("ca", "", "CA dosyası")
	code := flag.String("code", "", "çok kullanımlık kayıt kodu")
	n := flag.Int("n", 100, "cihaz sayısı")
	par := flag.Int("enroll-parallel", 16, "eşzamanlı kayıt")
	every := flag.Duration("every", time.Minute, "yenileme aralığı")
	dur := flag.Duration("for", 2*time.Minute, "süre")
	fail := flag.Float64("fail", 0.02, "görev başarısızlık oranı")
	missing := flag.Float64("missing", 0.1, "taramada eksik çıkan yama oranı")
	useWS := flag.Bool("ws", true, "bildirim kanalını aç")
	prefix := flag.String("prefix", "PC", "bilgisayar adı öneki")
	logs := flag.String("logs", "", "log modu: SIEM HTTP giriş adresi")
	token := flag.String("token", "", "log kaynağı anahtarı")
	eps := flag.Int("eps", 5000, "log modu: saniyedeki kayıt")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	st := &stats{lat: map[string][]float64{}, err: map[string]int{}}
	if *logs != "" {
		sendLogs(ctx, st, *logs, *token, *eps, *dur)
		st.print()
		return
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
	t0 := time.Now()
	sem := make(chan struct{}, *par)
	var wg, enr sync.WaitGroup
	var online, tasks atomic.Int64
	begin := make(chan struct{})
	for i := range *n {
		enr.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			host := fmt.Sprintf("%s-%04d", *prefix, i+1)
			osn, ver := "windows", []string{"11 24H2", "11 23H2", "10 22H2"}[i%3]
			if i%9 == 8 {
				osn, ver = "linux", "Ubuntu 24.04"
			}
			var id *agent.Identity
			var key []byte
			sem <- struct{}{}
			err := st.time("kayıt", func() (err error) {
				id, key, err = agent.Enroll(ctx, *gw, string(pem), *code, map[string]any{"hostname": host, "serial_number": "SN" + host, "os_info": map[string]string{"type": osn, "version": ver}})
				return
			})
			<-sem
			enr.Done()
			if err != nil {
				return
			}
			cl, err := agent.NewClient(id, key)
			if err != nil {
				return
			}
			online.Add(1)
			device(ctx, begin, st, cl, i, osn, ver, host, *every, *dur, *fail, *missing, *useWS, &tasks)
		}()
	}
	enr.Wait()
	fmt.Printf("%d cihaz %.1f sn içinde kaydoldu\n", online.Load(), time.Since(t0).Seconds())
	close(begin)
	wg.Wait()
	fmt.Printf("%d görev raporlandı\n", tasks.Load())
	st.print()
}

func device(ctx context.Context, begin chan struct{}, st *stats, cl *agent.Client, i int, osn, ver, host string, every, dur time.Duration, fail, missing float64, useWS bool, tasks *atomic.Int64) {
	<-begin
	ctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	wake := make(chan struct{}, 1)
	pause := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-wake:
			return true
		case <-time.After(d):
			return true
		}
	}
	if !pause(rand.N(every)) {
		return
	}
	if useWS {
		go func() {
			c, _, err := websocket.Dial(ctx, "wss"+cl.Base[len("https"):]+"/ws", &websocket.DialOptions{HTTPClient: &http.Client{Transport: cl.HTTP.Transport}})
			if err != nil {
				return
			}
			defer c.CloseNow()
			for {
				if _, _, err := c.Read(ctx); err != nil {
					return
				}
				poke(wake)
			}
		}()
	}
	sw := []map[string]string{{"name": "Google Chrome", "version": "131.0.6778.86", "publisher": "Google"}, {"name": "7-Zip 24.08", "version": "24.08", "publisher": "Igor Pavlov"}, {"name": "Microsoft Office 365", "version": "16.0.18227", "publisher": "Microsoft"}}
	for k := range 60 {
		sw = append(sw, map[string]string{"name": fmt.Sprintf("Uygulama %02d", (i+k)%90), "version": "1." + fmt.Sprint(k), "publisher": "Test"})
	}
	_ = st.time("envanter", func() error {
		return cl.Do(ctx, "POST", "/inventory", map[string]any{"captured_at": time.Now().UTC(), "hardware": map[string]any{"cpu_model": "Intel Core i5-1335U", "memory_bytes": 16 << 30, "disk_total_bytes": 512e9, "disk_free_bytes": 100e9 + rand.Float64()*300e9}, "os": map[string]any{"version": ver, "hostname": host}, "network": map[string]any{"addresses": []string{fmt.Sprintf("10.20.%d.%d", i/250, i%250+1)}}, "software": sw, "users": []map[string]any{{"username": fmt.Sprintf("kullanici%d", i+1), "is_primary": true}}}, nil)
	})
	vers := map[string]int{}
	states := []map[string]any{}
	for {
		var out struct {
			Pending []any `json:"pending_tasks"`
			Updates []any `json:"policy_updates"`
		}
		if err := st.time("yenileme", func() error {
			return cl.Do(ctx, "POST", "/refresh", map[string]any{"agent_version": "1.0.0", "os_type": osn, "last_policy_versions": vers, "policy_states": states}, &out)
		}); err != nil && ctx.Err() != nil {
			return
		} else if err == nil {
			states = states[:0]
		}
		if len(out.Updates) > 0 {
			var ps struct {
				Policies []struct {
					ID      string
					Version int
				}
			}
			_ = st.time("politika", func() error { return cl.Do(ctx, "GET", "/policies", nil, &ps) })
			for _, x := range ps.Policies {
				if vers[x.ID] != x.Version {
					vers[x.ID] = x.Version
					state, e := "compliant", ""
					if rand.Float64() < fail*2 {
						state, e = "non_compliant", "Disk şifrelemesi kapalı"
					}
					states = append(states, map[string]any{"policy_id": x.ID, "version": x.Version, "state": state, "error": e})
				}
			}
			poke(wake)
		}
		var pend struct {
			Tasks []struct{ ID, Type string }
		}
		if len(out.Pending) > 0 {
			_ = st.time("görev listesi", func() error { return cl.Do(ctx, "GET", "/tasks/pending", nil, &pend) })
		}
		for _, t := range pend.Tasks {
			if t.Type == "patch.scan" {
				_ = st.time("tarama", func() error { return scan(ctx, cl, osn, missing) })
			}
			body := map[string]any{"state": "done"}
			if t.Type != "patch.scan" && rand.Float64() < fail {
				body = map[string]any{"state": "failed", "error": "Yük testi: benzetilmiş hata"}
			}
			_ = st.time("görev raporu", func() error { return cl.Do(ctx, "POST", "/tasks/"+t.ID+"/status", body, nil) })
			tasks.Add(1)
		}
		if !pause(every/2 + rand.N(every)) {
			return
		}
	}
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func scan(ctx context.Context, cl *agent.Client, osn string, missing float64) error {
	var cat struct {
		Version string
		Patches []struct{ ID string }
	}
	if err := cl.Do(ctx, "GET", "/catalog?os="+osn, nil, &cat); err != nil {
		return err
	}
	miss, have := []string{}, []string{}
	for _, p := range cat.Patches {
		if rand.Float64() < missing {
			miss = append(miss, p.ID)
		} else {
			have = append(have, p.ID)
		}
	}
	return cl.Do(ctx, "POST", "/scan-results", map[string]any{"scan_type": "patch", "catalog_version": cat.Version, "missing_patches": miss, "installed_patches": have}, nil)
}

func sendLogs(ctx context.Context, st *stats, url, token string, eps int, dur time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	const batch = 500
	var sent, size atomic.Int64
	tick := time.NewTicker(time.Second * batch / time.Duration(eps))
	defer tick.Stop()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	t0 := time.Now()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			var b bytes.Buffer
			for range batch {
				j, _ := json.Marshal(map[string]any{"@timestamp": time.Now().UTC(), "message": "Accepted connection policy=allow-web action=pass bytes_sent=18234 bytes_received=992 session=7712831 app=https category=business", "source": map[string]any{"ip": fmt.Sprintf("10.%d.%d.%d", rand.N(20), rand.N(250), rand.N(250))}, "destination": map[string]any{"ip": "185.12.4.9", "port": 443}, "event": map[string]any{"action": "connection", "outcome": "success", "category": "network"}, "host": map[string]any{"name": "fw-merkez-01"}, "user": map[string]any{"name": fmt.Sprintf("kullanici%d", rand.N(2000))}})
				b.Write(j)
				b.WriteByte('\n')
			}
			k := b.Len()
			if st.time("log paketi", func() error {
				req, _ := http.NewRequestWithContext(context.WithoutCancel(ctx), "POST", url, &b)
				req.Header.Set("Authorization", "Bearer "+token)
				r, err := http.DefaultClient.Do(req)
				if err != nil {
					return err
				}
				defer r.Body.Close()
				if r.StatusCode != 202 {
					return fmt.Errorf("HTTP %d", r.StatusCode)
				}
				return nil
			}) == nil {
				sent.Add(batch)
				size.Add(int64(k))
			}
		}()
	}
	wg.Wait()
	s := time.Since(t0).Seconds()
	fmt.Printf("%d kayıt, saniyede %.0f kayıt, %.1f MB/sn (günlük karşılığı %.0f GB)\n", sent.Load(), float64(sent.Load())/s, float64(size.Load())/s/1e6, float64(size.Load())/s*86400/1e9)
}
