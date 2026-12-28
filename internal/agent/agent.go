// Package agent: uç noktada çalışan LMS agent'ı. Sunucuya yalnızca dışarı doğru bağlanır, hiçbir port dinlemez.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/kurum/lms/internal/pki"
)

// Version derleme sırasında -ldflags ile verilir.
var Version = "1.0.0"

// UpdateKey, agent güncellemelerini imzalayan açık anahtardır (base64 Ed25519; -ldflags ile gömülür).
var UpdateKey = ""

type Agent struct {
	Dir   string
	Log   *slog.Logger
	OS    Platform
	Tick  time.Duration // görev döngüsü aralığı
	Quit  func()        // kayıt kapatıldığında servisi durdurur
	id    *Identity
	st    *store
	mu    sync.RWMutex
	cl    *Client
	wake  chan struct{}
	work  chan struct{}
	flush chan struct{}
	sens  *sensors

	sessions sync.Map // işlenmiş uzak oturum istekleri
}

func osName() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func New(dir string, log *slog.Logger, plat Platform) (*Agent, error) {
	id, key, err := LoadIdentity(dir)
	if err != nil {
		return nil, err
	}
	cl, err := NewClient(id, key)
	if err != nil {
		return nil, err
	}
	st, err := openStore(filepath.Join(dir, "agent.db"))
	if err != nil {
		return nil, err
	}
	lang := id.Lang
	st.get("lang", &lang)
	SetLang(lang)
	if UpdateKey == "" {
		UpdateKey = id.UpdateKey
	}
	return &Agent{Dir: dir, Log: log, OS: plat, Tick: 5 * time.Second, id: id, st: st, cl: cl, wake: make(chan struct{}, 1), work: make(chan struct{}, 1), flush: make(chan struct{}, 1), Quit: func() {}}, nil
}

func (a *Agent) client() *Client { a.mu.RLock(); defer a.mu.RUnlock(); return a.cl }

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Run, ctx bitene kadar tüm döngüleri çalıştırır.
func (a *Agent) Run(ctx context.Context) error {
	defer a.st.db.Close()
	startup()
	a.Log.Info("agent başladı", "version", Version, "device_id", a.id.DeviceID)
	a.confirmUpdate()
	go a.reisolate(ctx)
	a.sens = newSensors(a)
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){a.pollLoop, a.wsLoop, a.taskLoop, a.reportLoop, a.sens.run} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { // tek modülün hatası agent'ı düşürmesin; servis yöneticisi yine de son güvencedir
				if v := recover(); v != nil {
					a.Log.Error("modül çöktü", "err", v)
					os.Exit(3)
				}
			}()
			f(ctx)
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func sleep(ctx context.Context, d time.Duration, c <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-c:
	}
	return true
}

func (a *Agent) pollLoop(ctx context.Context) {
	back := 30 * time.Second
	for {
		next, err := a.Refresh(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			var he *HTTPError
			if errors.As(err, &he) && he.Status == 401 {
				a.Log.Error("cihaz sertifikası kabul edilmiyor; yeniden kayıt gerekebilir", "err", err)
				back = time.Hour
			} else {
				a.Log.Warn("yenileme başarısız, son politikalarla devam ediliyor", "err", err)
			}
			next = back/2 + rand.N(back)
			back = min(back*2, time.Hour)
		} else {
			back = 30 * time.Second
		}
		if !sleep(ctx, next, a.wake) {
			return
		}
	}
}

// reisolate, yeniden başlatmada silinen yalıtım kurallarını (Linux nftables, macOS pf) geri getirir.
func (a *Agent) reisolate(ctx context.Context) {
	var on bool
	if runtime.GOOS == "windows" || !a.st.get("isolated", &on) || !on { // Windows güvenlik duvarı kuralları kalıcıdır
		return
	}
	for ctx.Err() == nil {
		if err := a.OS.Isolate(ctx, true, a.serverHosts()); err == nil {
			a.Log.Info("ağ yalıtımı yeniden uygulandı")
			return
		} else {
			a.Log.Error("ağ yalıtımı yeniden uygulanamadı", "err", err)
		}
		sleep(ctx, 10*time.Second, nil)
	}
}

// Refresh tek bir yenileme turudur: durum bildirir, politika ve görevleri çeker, envanteri gönderir.
func (a *Agent) Refresh(ctx context.Context) (time.Duration, error) {
	ps, err := a.st.policies()
	if err != nil {
		return 0, err
	}
	vers, states, marks := map[string]int{}, []any{}, map[string]string{}
	for _, x := range ps {
		vers[x.ID] = x.Version
		mark := strconv.Itoa(x.Version) + x.State + x.Error
		if x.State != "" && x.Reported != mark {
			states = append(states, map[string]any{"policy_id": x.ID, "version": x.Version, "state": x.State, "error": x.Error})
			marks[x.ID] = mark
		}
	}
	var out struct {
		Next    int `json:"next_poll_after_sec"`
		Updates []struct {
			ID string `json:"id"`
		} `json:"policy_updates"`
		Active  []string `json:"active_policies"`
		Tasks   []struct{ ID string }
		Pending []struct {
			ID string `json:"id"`
		} `json:"pending_tasks"`
		Catalog string `json:"catalog_version"`
		Renew   bool   `json:"renew_certificate"`
		Lang    string `json:"lang"`
	}
	if err := a.client().Do(ctx, "POST", "/refresh", map[string]any{"agent_version": Version, "os_type": osName(), "last_policy_versions": vers, "policy_states": states}, &out); err != nil {
		return 0, err
	}
	if out.Lang != "" {
		SetLang(out.Lang)
		_ = a.st.set("lang", out.Lang)
	}
	for id, m := range marks {
		if err := a.st.policyReported(id, m); err != nil {
			return 0, err
		}
	}
	if len(out.Updates) > 0 || len(out.Active) != len(ps) {
		if err := a.pullPolicies(ctx); err != nil {
			return 0, err
		}
	}
	if len(out.Pending) > 0 {
		if err := a.pullTasks(ctx); err != nil {
			return 0, err
		}
	}
	if out.Renew {
		if err := a.renew(ctx); err != nil {
			a.Log.Error("sertifika yenilenemedi", "err", err)
		}
	}
	_ = a.st.set("catalog_version", out.Catalog)
	if err := a.sendInventory(); err != nil {
		a.Log.Warn("envanter toplanamadı", "err", err)
	}
	a.applyPolicies(ctx)
	poke(a.flush)
	// Uygulama sonucu 90 dakika beklemeden bildirilir.
	if cur, err := a.st.policies(); err == nil {
		for _, x := range cur {
			if x.State != "" && x.Reported != strconv.Itoa(x.Version)+x.State+x.Error {
				return 5 * time.Second, nil
			}
		}
	}
	return time.Duration(max(out.Next, 60)) * time.Second, nil
}

func (a *Agent) pullPolicies(ctx context.Context) error {
	var out struct {
		Policies []Policy `json:"policies"`
	}
	if err := a.client().Do(ctx, "GET", "/policies", nil, &out); err != nil {
		return err
	}
	return a.st.savePolicies(out.Policies)
}

func (a *Agent) pullTasks(ctx context.Context) error {
	var out struct {
		Tasks []struct {
			ID        string          `json:"id"`
			Type      string          `json:"type"`
			Payload   json.RawMessage `json:"payload"`
			NotBefore *time.Time      `json:"not_before"`
			Deadline  *time.Time      `json:"deadline"`
		} `json:"tasks"`
	}
	if err := a.client().Do(ctx, "GET", "/tasks/pending", nil, &out); err != nil {
		return err
	}
	unix := func(t *time.Time) int64 {
		if t == nil {
			return 0
		}
		return t.Unix()
	}
	for _, t := range out.Tasks {
		if err := a.st.addTask(task{ID: t.ID, Type: t.Type, Payload: t.Payload, NotBefore: unix(t.NotBefore), Deadline: unix(t.Deadline)}); err != nil {
			return err
		}
	}
	poke(a.work)
	return nil
}

func (a *Agent) renew(ctx context.Context) error {
	host, _ := os.Hostname()
	csr, key, err := pki.NewCSR(host)
	if err != nil {
		return err
	}
	var out struct {
		Cert string `json:"certificate_pem"`
	}
	if err := a.client().Do(ctx, "POST", "/renew", map[string]string{"csr_pem": string(csr)}, &out); err != nil {
		return err
	}
	id := *a.id
	id.CertPEM = out.Cert
	cl, err := NewClient(&id, key)
	if err != nil {
		return err
	}
	if err := SaveIdentity(a.Dir, &id, key); err != nil {
		return err
	}
	a.mu.Lock()
	a.id, a.cl = &id, cl
	a.mu.Unlock()
	a.Log.Info("cihaz sertifikası yenilendi")
	return nil
}

// reportLoop, kalıcı kuyruktaki raporları sırayla gönderir. Geçici hatada bekler, kalıcı redde kaydı düşürür.
func (a *Agent) reportLoop(ctx context.Context) {
	back := time.Second
	for {
		r, err := a.st.nextReport()
		if err != nil {
			a.Log.Error("rapor kuyruğu okunamadı", "err", err)
		}
		if r == nil {
			if !sleep(ctx, 15*time.Second, a.flush) {
				return
			}
			continue
		}
		err = a.client().Do(ctx, "POST", r.path, r.body, nil)
		var he *HTTPError
		permanent := errors.As(err, &he) && he.Status >= 400 && he.Status < 500 && he.Status != 401 && he.Status != 408 && he.Status != 429
		if err == nil || permanent {
			if permanent {
				a.Log.Error("sunucu raporu kabul etmedi", "path", r.path, "err", err)
			}
			if err := a.st.dropReport(r.seq); err != nil {
				a.Log.Error("rapor silinemedi", "err", err)
			}
			back = time.Second
			continue
		}
		if ctx.Err() != nil || !sleep(ctx, back+rand.N(back), nil) {
			return
		}
		back = min(back*2, 5*time.Minute)
	}
}

// wsLoop, bildirim kanalını açık tutar. Kanal yoksa düzenli yenileme yeterlidir.
func (a *Agent) wsLoop(ctx context.Context) {
	back := time.Second
	for ctx.Err() == nil {
		cl := a.client()
		c, _, err := websocket.Dial(ctx, "wss"+cl.Base[len("https"):]+"/ws", &websocket.DialOptions{HTTPClient: &http.Client{Transport: cl.HTTP.Transport}})
		if err == nil {
			back = time.Second
			c.SetReadLimit(1 << 20)
			for {
				_, b, err := c.Read(ctx)
				if err != nil {
					break
				}
				a.onNotify(ctx, b)
			}
			_ = c.CloseNow()
		}
		if !sleep(ctx, back+rand.N(back), nil) {
			return
		}
		back = min(back*2, 10*time.Minute)
	}
}

func (a *Agent) onNotify(ctx context.Context, b []byte) {
	var m struct {
		Type   string          `json:"type"`
		Data   json.RawMessage `json:"data"`
		Spread int             `json:"spread_sec"`
	}
	if json.Unmarshal(b, &m) != nil {
		return
	}
	wait := time.Duration(0)
	if m.Spread > 0 {
		wait = rand.N(time.Duration(m.Spread) * time.Second)
	}
	switch m.Type {
	case "refresh_now", "task_available":
		time.AfterFunc(wait, func() { poke(a.wake) })
	case "remote_request":
		go a.remote(ctx, m.Data)
	}
}
