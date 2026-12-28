package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kurum/lms/internal/platform"
	"golang.org/x/crypto/nacl/box"
)

const maxTaskRetry = 3

func (a *Agent) taskLoop(ctx context.Context) {
	for {
		if err := a.RunDue(ctx); err != nil && ctx.Err() == nil {
			a.Log.Error("görev döngüsü", "err", err)
		}
		if !sleep(ctx, a.Tick, a.work) {
			return
		}
	}
}

// RunDue, zamanı gelmiş görevleri sırayla yürütür.
func (a *Agent) RunDue(ctx context.Context) error {
	ts, err := a.st.openTasks(time.Now().Unix())
	if err != nil {
		return err
	}
	for _, t := range ts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		a.execute(ctx, t)
	}
	return a.st.prune()
}

// installPayload, kurulum görevlerinin ortak alanlarıdır.
type installPayload struct {
	Hash      string            `json:"content_hash"`
	Type      string            `json:"package_type"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	File      string            `json:"file_name"`
	Install   json.RawMessage   `json:"install"`
	Args      string            `json:"install_args"`
	Uninstall string            `json:"uninstall_args"`
	Detection Detection         `json:"detection"`
	Vendor    string            `json:"vendor_id"`
	Window    platform.Window   `json:"maintenance_window"`
	Reboot    string            `json:"reboot_policy"`
	Notify    bool              `json:"notify_user"`
	opts      map[string]string `json:"-"`
}

func (a *Agent) finish(t task, res Result, extra map[string]any) {
	state, rep := "done", map[string]any{"state": "done", "exit_code": res.Exit, "log": res.Log}
	if res.Err != nil {
		state = "failed"
		rep["state"], rep["error"] = "failed", trText(res.Err.Error())
	}
	if extra == nil {
		extra = map[string]any{}
	}
	if res.Reboot {
		extra["reboot_required"] = true
	}
	if len(extra) > 0 {
		rep["result"] = extra
	}
	if err := a.st.setTask(t.ID, state, rep); err != nil {
		a.Log.Error("görev sonucu yazılamadı", "task", t.ID, "err", err)
	}
	a.Log.Info("görev bitti", "task", t.ID, "type", t.Type, "state", state, "err", res.Err)
	poke(a.flush)
}

func (a *Agent) state(t task, s string) { // ara durumları da kalıcı kuyruktan bildirir
	if err := a.st.setTask(t.ID, s, map[string]any{"state": s}); err != nil {
		a.Log.Error("görev durumu yazılamadı", "err", err)
	}
	poke(a.flush)
}

func (a *Agent) execute(ctx context.Context, t task) {
	if t.Deadline > 0 && time.Now().Unix() > t.Deadline {
		a.finish(t, Result{Err: errors.New("Görevin süresi geçti")}, nil)
		return
	}
	switch t.Type {
	case "patch.scan":
		a.finish(t, Result{Err: a.Scan(ctx)}, nil)
	case "patch.install", "software.install":
		a.install(ctx, t)
	case "software.uninstall", "patch.uninstall":
		a.uninstall(ctx, t)
	case "edr.isolate", "edr.unisolate":
		err := a.OS.Isolate(ctx, t.Type == "edr.isolate", a.serverHosts())
		if err == nil {
			err = a.st.set("isolated", t.Type == "edr.isolate")
		}
		a.finish(t, Result{Err: err}, nil)
	case "edr.kill_process":
		p, err := dec[struct {
			PID int `json:"pid"`
		}](t.Payload)
		if err == nil {
			if p.PID <= 1 || p.PID == os.Getpid() {
				err = errors.New("Bu süreç sonlandırılamaz")
			} else {
				err = a.OS.Kill(p.PID)
			}
		}
		a.finish(t, Result{Err: err}, nil)
	case "pam.rotate_local_admin":
		a.rotate(ctx, t)
	case "agent.update":
		a.update(ctx, t)
	case "agent.decommission":
		a.decommission(ctx, t)
	default:
		a.finish(t, Result{Err: fmt.Errorf("agent bu görevi tanımıyor: %s", t.Type)}, nil)
	}
}

func (a *Agent) serverHosts() []string {
	u, err := url.Parse(a.id.Server)
	if err != nil {
		return nil
	}
	ips := []string{}
	if x, err := net.LookupHost(u.Hostname()); err == nil {
		ips = x
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	for i := range ips {
		ips[i] = net.JoinHostPort(ips[i], port)
	}
	return ips
}

// retry, geçici hatada görevi sınırlı sayıda yeniden kuyruğa alır.
func (a *Agent) retry(t task, err error) {
	if t.Retry+1 >= maxTaskRetry {
		a.finish(t, Result{Exit: -1, Err: err}, nil)
		return
	}
	wait := time.Duration(1<<t.Retry) * time.Minute
	a.Log.Warn("görev yeniden denenecek", "task", t.ID, "err", err, "wait", wait)
	if e := a.st.retryTask(t.ID, time.Now().Add(wait).Unix()); e != nil {
		a.Log.Error("görev ertelenemedi", "err", e)
	}
}

func (a *Agent) installed(ctx context.Context, p installPayload) string {
	if p.Detection.Name == "" {
		return missing
	}
	var sw []Software
	var kb map[string]bool
	if p.Detection.Type == "kb" {
		kb, _, _ = a.OS.Hotfixes(ctx)
	} else {
		sw, _ = a.OS.Software(ctx)
	}
	return detect(p.Detection, sw, kb, a.OS.OSVersion())
}

func (a *Agent) install(ctx context.Context, t task) {
	p, err := dec[installPayload](t.Payload)
	if err != nil {
		a.finish(t, Result{Err: errors.New("Görev içeriği okunamadı")}, nil)
		return
	}
	_ = json.Unmarshal(p.Install, &p.opts)
	// Kurulum sırasında cihaz kapandıysa: önce gerçekten kurulup kurulmadığına bak.
	if t.State == "running" || t.State == "verifying" || t.State == "queued" {
		if a.installed(ctx, p) == present {
			a.finish(t, Result{Log: tr("Zaten kurulu.")}, nil)
			return
		}
	}
	file := ""
	if p.Hash != "" { // indirme pencere beklemez; kurulum hazır bekler
		if t.State == "queued" {
			a.state(t, "downloading")
			t.State = "downloading"
		}
		if file, err = a.client().Fetch(ctx, p.Hash, filepath.Join(a.Dir, "content")); err != nil {
			if ctx.Err() == nil {
				a.retry(t, fmt.Errorf("İçerik indirilemedi: %w", err))
			}
			return
		}
	}
	if !p.Window.Contains(time.Now()) {
		return // görev açık kalır, pencere başlayınca aynı döngüde çalışır
	}
	if p.Notify {
		a.OS.NotifyUser(tr("Yazılım kurulumu"), tr("%s kuruluyor.", strings.TrimSpace(p.Name+" "+p.Version)))
	}
	a.state(t, "running")
	// Dosya, hash denetimi ile çalıştırma arasında değişmesin: kurulumdan hemen önce yeniden doğrulanır.
	if file != "" {
		if ok, _ := verify(file, p.Hash); !ok {
			_ = os.Remove(file)
			a.retry(t, errHash)
			return
		}
	}
	var res Result
	if t.Type == "patch.install" {
		res = a.OS.InstallPatch(ctx, p.Vendor, p.Detection, p.opts, file)
	} else {
		named := file + "-" + filepath.Base(strings.ReplaceAll(p.File, "\\", "/")) // kurucular uzantıya bakar
		if err := os.Rename(file, named); err == nil {
			file = named
		}
		res = a.OS.InstallPackage(ctx, p.Type, file, p.Args)
	}
	if ctx.Err() != nil {
		return // kapanıyoruz; durum "running" kalır ve açılışta tespit kuralıyla değerlendirilir
	}
	if res.Err == nil && p.Detection.Name != "" && !res.Reboot {
		a.state(t, "verifying")
		if a.installed(ctx, p) != present {
			res.Err = errors.New("Kurulum başarılı göründü ama tespit kuralı doğrulamadı")
		}
	}
	if file != "" {
		_ = os.Remove(file)
	}
	res.Log = strings.ToValidUTF8(res.Log, "")
	a.finish(t, res, nil)
	if res.Reboot {
		a.reboot(p)
	}
	if err := a.sendInventory(); err != nil {
		a.Log.Warn("envanter gönderilemedi", "err", err)
	}
	if t.Type == "patch.install" {
		if err := a.Scan(ctx); err != nil {
			a.Log.Warn("doğrulama taraması başarısız", "err", err)
		}
	}
}

func (a *Agent) reboot(p installPayload) {
	switch p.Reboot {
	case "never":
	case "prompt":
		a.OS.NotifyUser(tr("Yeniden başlatma gerekli"), tr("Güncellemelerin tamamlanması için bilgisayarınızı uygun olduğunuzda yeniden başlatın."))
	default:
		if err := a.OS.Reboot(10, tr("Güncellemeler kuruldu. Bilgisayar 10 dakika içinde yeniden başlatılacak, çalışmanızı kaydedin.")); err != nil {
			a.Log.Error("yeniden başlatma zamanlanamadı", "err", err)
		}
	}
}

func (a *Agent) uninstall(ctx context.Context, t task) {
	p, err := dec[installPayload](t.Payload)
	if err != nil {
		a.finish(t, Result{Err: errors.New("Görev içeriği okunamadı")}, nil)
		return
	}
	if !p.Window.Contains(time.Now()) {
		return
	}
	a.state(t, "running")
	if t.Type == "patch.uninstall" {
		a.finish(t, a.OS.UninstallPatch(ctx, p.Vendor, p.Detection), nil)
		return
	}
	file := ""
	if p.Type == "msi" || p.Type == "script" || p.Type == "exe" {
		if file, err = a.client().Fetch(ctx, p.Hash, filepath.Join(a.Dir, "content")); err != nil {
			a.retry(t, fmt.Errorf("İçerik indirilemedi: %w", err))
			return
		}
	}
	a.finish(t, a.OS.UninstallPackage(ctx, p.Type, p.Name, file, p.Uninstall), nil)
	_ = a.sendInventory()
}

func randomPassword(n int) (string, error) {
	const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_.+"
	b := make([]byte, n)
	for i := range b {
		x, err := rand.Int(rand.Reader, big.NewInt(int64(len(abc))))
		if err != nil {
			return "", err
		}
		b[i] = abc[x.Int64()]
	}
	return string(b), nil
}

// rotate, yeni yerel yönetici parolasını üretir. Mühürlü kopya parola değişmeden ÖNCE diske yazılır:
// tam o anda elektrik kesilse bile geçerli parola kaybolmaz.
func (a *Agent) rotate(ctx context.Context, t task) {
	p, err := dec[struct {
		User string `json:"username"`
		Key  []byte `json:"public_key"`
	}](t.Payload)
	if err != nil || len(p.Key) != 32 || p.User == "" {
		a.finish(t, Result{Err: errors.New("Görev içeriği okunamadı")}, nil)
		return
	}
	pw, err := randomPassword(24)
	if err != nil {
		a.finish(t, Result{Err: err}, nil)
		return
	}
	k := [32]byte(p.Key)
	sealed, err := box.SealAnonymous(nil, []byte(pw), &k, rand.Reader)
	if err == nil {
		err = a.st.scratch(t.ID, sealed)
	}
	if err == nil {
		err = a.OS.SetPassword(ctx, p.User, pw)
	}
	a.finish(t, Result{Err: err}, map[string]any{"sealed_password": base64.StdEncoding.EncodeToString(sealed)})
}

func (a *Agent) decommission(ctx context.Context, t task) {
	if err := a.st.savePolicies(nil); err != nil {
		a.Log.Error("politikalar kaldırılamadı", "err", err)
	}
	_, _ = a.OS.BlockUSB(ctx, false)
	var iso bool
	if a.st.get("isolated", &iso) && iso {
		_ = a.OS.Isolate(ctx, false, nil)
	}
	a.finish(t, Result{Log: tr("Politikalar kaldırıldı, cihaz kaydı kapatıldı.")}, nil)
	go func() { // rapor gittikten sonra anahtarı sil ve dur
		for i := 0; i < 60; i++ {
			if r, err := a.st.nextReport(); err == nil && r == nil {
				break
			}
			time.Sleep(time.Second)
		}
		_ = os.Remove(filepath.Join(a.Dir, keyFile))
		_ = os.Remove(filepath.Join(a.Dir, identFile))
		a.Quit()
	}()
}

// ---- Tarama ve envanter ----

type catalog struct {
	Version string `json:"version"`
	Patches []struct {
		ID         string    `json:"id"`
		Vendor     string    `json:"vendor_id"`
		Affected   string    `json:"affected_os"`
		Detection  Detection `json:"detection"`
		Supersedes []string  `json:"supersedes"`
	} `json:"patches"`
}

// Scan, yerel katalog kopyasıyla eksik yamaları bulur. Katalog alınamazsa son kopya kullanılır.
func (a *Agent) Scan(ctx context.Context) error {
	var c catalog
	if err := a.client().Do(ctx, "GET", "/catalog?os="+osName(), nil, &c); err == nil {
		if err := a.st.set("catalog", c); err != nil {
			return err
		}
	} else if !a.st.get("catalog", &c) {
		return fmt.Errorf("Yama kataloğu alınamadı: %w", err)
	}
	sw, err := a.OS.Software(ctx)
	if err != nil {
		return err
	}
	kbs, pending, err := a.OS.Hotfixes(ctx)
	if err != nil {
		return fmt.Errorf("Güncelleme geçmişi okunamadı: %w", err)
	}
	ver := a.OS.OSVersion()
	st, sup := map[string]string{}, map[string]bool{}
	for _, x := range c.Patches {
		if x.Affected != "" && !strings.HasPrefix(strings.ToLower(ver), strings.ToLower(x.Affected)) {
			continue
		}
		if st[x.Vendor] = detect(x.Detection, sw, kbs, ver); st[x.Vendor] == present {
			for _, s := range x.Supersedes {
				sup[s] = true
			}
		}
	}
	miss, have := []string{}, []string{}
	for _, x := range c.Patches {
		switch {
		case st[x.Vendor] == present, st[x.Vendor] == missing && sup[x.Vendor]: // yerine geçen yama kuruluysa eksik sayılmaz
			have = append(have, x.ID)
		case st[x.Vendor] == missing:
			miss = append(miss, x.ID)
		}
	}
	_ = a.st.set("last_scan", time.Now())
	rep := map[string]any{"scan_type": "patch", "catalog_version": c.Version, "missing_patches": miss, "installed_patches": have}
	if pending {
		rep["reboot_pending"] = true
	}
	if err := a.st.enqueue("/scan-results", rep); err != nil {
		return err
	}
	poke(a.flush)
	return nil
}

// sendInventory, envanter değiştiyse gönderir. Sürekli oynayan değerler (boş disk) karşılaştırmaya girmez.
func (a *Agent) sendInventory() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	hw, osi, nw := a.OS.Facts()
	sw, err := a.OS.Software(ctx)
	if err != nil {
		return err
	}
	users := a.OS.Users()
	stable := map[string]any{}
	for k, v := range hw {
		if k != "disk_free_bytes" {
			stable[k] = v
		}
	}
	b, _ := json.Marshal([]any{stable, osi, nw, sw, users})
	h := platform.HashToken(string(b))
	var prev string
	var at time.Time
	a.st.get("inventory_hash", &prev)
	a.st.get("inventory_at", &at)
	if prev == h && time.Since(at) < 24*time.Hour {
		return nil
	}
	if err := a.st.enqueue("/inventory", map[string]any{"captured_at": time.Now().UTC(), "hardware": hw, "os": osi, "network": nw, "software": sw, "users": users}); err != nil {
		return err
	}
	_ = a.st.set("inventory_at", time.Now())
	poke(a.flush)
	return a.st.set("inventory_hash", h)
}
