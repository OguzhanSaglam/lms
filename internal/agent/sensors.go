package agent

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kurum/lms/internal/platform"
)

type dlpRule struct {
	ID     string `json:"dlp_policy_id"`
	Name   string `json:"rule_name"`
	Kind   string `json:"kind"`
	Action string `json:"action"`
	Pats   []struct {
		Name  string `json:"name"`
		Regex string `json:"regex"`
		re    *regexp.Regexp
	} `json:"patterns"`
	Paths []string `json:"paths"`
}

func parseDLP(b []byte) (dlpRule, error) {
	r, err := dec[dlpRule](b)
	if err != nil {
		return r, errors.New("Koruma kuralı okunamadı")
	}
	for i := range r.Pats {
		if r.Pats[i].re, err = regexp.Compile(r.Pats[i].Regex); err != nil {
			return r, errors.New("Koruma deseni geçersiz: " + r.Pats[i].Name)
		}
	}
	return r, nil
}

// sensors, güvenlik telemetrisi, deneyim ölçümü ve veri koruma denetimlerini toplar.
type sensors struct {
	a    *Agent
	mu   sync.Mutex
	usb  bool
	was  bool
	dlp  []dlpRule
	buf  []map[string]any
	seen map[int]string
}

func newSensors(a *Agent) *sensors { return &sensors{a: a} }

func (s *sensors) setDLP(usb bool, r []dlpRule) { s.mu.Lock(); s.usb, s.dlp = usb, r; s.mu.Unlock() }

func (s *sensors) add(m map[string]any) {
	m["at"] = time.Now().UTC().Format(time.RFC3339)
	s.mu.Lock()
	s.buf = append(s.buf, m)
	s.mu.Unlock()
}

func (s *sensors) flush() {
	s.mu.Lock()
	b := s.buf
	s.buf = nil
	s.mu.Unlock()
	for len(b) > 0 {
		n := min(len(b), 200)
		if err := s.a.st.enqueue("/telemetry", map[string]any{"samples": b[:n]}); err != nil {
			s.a.Log.Error("telemetri yazılamadı", "err", err)
		}
		b = b[n:]
	}
	poke(s.a.flush)
}

func (s *sensors) run(ctx context.Context) {
	proc, flush, slow := time.NewTicker(3*time.Second), time.NewTicker(20*time.Second), time.NewTicker(time.Hour)
	defer proc.Stop()
	defer flush.Stop()
	defer slow.Stop()
	s.processes()
	if h := s.a.OS.Health(ctx); h != nil {
		h["kind"] = "dex"
		s.add(h)
	}
	s.content(ctx)
	s.flush()
	for {
		select {
		case <-ctx.Done():
			s.flush()
			return
		case <-proc.C:
			s.processes()
			s.usbCheck(ctx)
		case <-flush.C:
			s.mu.Lock()
			n := len(s.buf)
			s.mu.Unlock()
			if n > 0 {
				s.flush()
			}
		case <-slow.C:
			if h := s.a.OS.Health(ctx); h != nil {
				h["kind"] = "dex"
				s.add(h)
			}
			s.content(ctx)
		}
	}
}

// processes, son bakıştan beri başlayan süreçleri raporlar. İlk tur yalnızca başlangıç durumunu alır.
func (s *sensors) processes() {
	ps, err := s.a.OS.Processes()
	if err != nil {
		return
	}
	first := s.seen == nil
	now := make(map[int]string, len(ps))
	for _, p := range ps {
		now[p.PID] = p.Name
		if first || s.seen[p.PID] == p.Name || p.PID == os.Getpid() {
			continue
		}
		if p.Cmdline == "" {
			p.Cmdline = s.a.OS.CommandLine(p.PID)
		}
		if len(p.Cmdline) > 2000 {
			p.Cmdline = strings.ToValidUTF8(p.Cmdline[:2000], "")
		}
		s.add(map[string]any{"kind": "process", "pid": p.PID, "name": strings.ToLower(p.Name), "parent": strings.ToLower(p.Parent), "cmdline": p.Cmdline, "user": p.User})
	}
	s.seen = now
}

func (s *sensors) usbCheck(ctx context.Context) {
	s.mu.Lock()
	want, was := s.usb, s.was
	var rule dlpRule
	for _, r := range s.dlp {
		if r.Kind == "usb" && (r.Action == "block") == want {
			rule = r
		}
	}
	s.was = want
	s.mu.Unlock()
	if !want && !was {
		return
	}
	names, err := s.a.OS.BlockUSB(ctx, want)
	if err != nil && !errors.Is(err, errUnsupported) {
		s.a.Log.Error("USB denetimi uygulanamadı", "err", err)
	}
	for _, n := range names {
		s.add(map[string]any{"kind": "dlp", "policy_id": rule.ID, "rule_name": rule.Name, "action_taken": "blocked", "device": n})
	}
}

// content, izlenen klasörlerdeki metin dosyalarında hassas veri desenlerini arar. Eşleşen metin
// sunucuya gönderilmez; yalnızca dosya yolu, hash ve eşleşme sayısı bildirilir (KVKK: veri minimizasyonu).
func (s *sensors) content(ctx context.Context) {
	s.mu.Lock()
	rules := s.dlp
	s.mu.Unlock()
	known := map[string]bool{}
	s.a.st.get("dlp_seen", &known)
	dirty := false
	for _, r := range rules {
		if r.Kind != "content" {
			continue
		}
		for _, root := range r.Paths {
			_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil || !d.Type().IsRegular() {
					return nil
				}
				st, err := d.Info()
				if err != nil || st.Size() == 0 || st.Size() > 10<<20 {
					return nil
				}
				key := platform.HashToken(r.ID + "|" + path + "|" + st.ModTime().String())[:24]
				if known[key] {
					return nil
				}
				known[key], dirty = true, true
				n, h := matchFile(path, r)
				if n > 0 {
					s.add(map[string]any{"kind": "dlp", "policy_id": r.ID, "rule_name": r.Name, "action_taken": "reported", "file_path": path, "file_hash": h, "match_count": n})
				}
				return nil
			})
		}
	}
	if dirty {
		_ = s.a.st.set("dlp_seen", known)
	}
}

func matchFile(path string, r dlpRule) (int, string) {
	f, err := os.Open(path)
	if err != nil {
		return 0, ""
	}
	defer f.Close()
	head, _ := bufio.NewReader(f).Peek(512)
	if !utf8.Valid(head[:len(head)-len(head)%4]) && strings.ContainsRune(string(head), 0) {
		return 0, ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, ""
	}
	n := 0
	for _, p := range r.Pats {
		n += len(p.re.FindAllIndex(b, 1000))
	}
	if n == 0 {
		return 0, ""
	}
	return n, platform.HashToken(string(b))
}
