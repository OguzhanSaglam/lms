package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// applyPolicies, önbellekteki politikaları uygular. Sunucuya ulaşılamasa da çalışır.
func (a *Agent) applyPolicies(ctx context.Context) {
	ps, err := a.st.policies()
	if err != nil {
		a.Log.Error("politikalar okunamadı", "err", err)
		return
	}
	usb, dlp := false, []dlpRule{}
	scanEvery := 24 * time.Hour
	for _, x := range ps {
		var d struct {
			Settings json.RawMessage `json:"settings"`
		}
		var bad []string
		if err := json.Unmarshal(x.Definition, &d); err != nil {
			bad = []string{"Politika içeriği okunamadı"}
		} else {
			switch x.Type {
			case "security":
				m, err := dec[map[string]any](d.Settings)
				if err != nil {
					bad = []string{"Ayarlar okunamadı"}
				} else {
					bad = a.OS.Enforce(ctx, m)
				}
			case "config":
				bad = a.applyFiles(d.Settings)
			case "patch":
				m, _ := dec[struct {
					Hours float64 `json:"scan_interval_hours"`
				}](d.Settings)
				if m.Hours >= 1 {
					scanEvery = time.Duration(m.Hours * float64(time.Hour))
				}
			case "dlp":
				r, err := parseDLP(d.Settings)
				if err != nil {
					bad = []string{err.Error()}
				} else if r.Kind == "usb" {
					usb = usb || r.Action == "block"
					dlp = append(dlp, r)
				} else {
					dlp = append(dlp, r)
				}
			}
		}
		for i := range bad {
			bad[i] = trText(bad[i])
		}
		st := "compliant"
		if len(bad) > 0 {
			st = "non_compliant"
		}
		if err := a.st.policyResult(x.ID, st, strings.Join(bad, ", ")); err != nil {
			a.Log.Error("politika sonucu yazılamadı", "err", err)
		}
	}
	a.sens.setDLP(usb, dlp)
	var last time.Time
	a.st.get("last_scan", &last)
	if time.Since(last) > scanEvery {
		go func() {
			if err := a.Scan(ctx); err != nil && ctx.Err() == nil {
				a.Log.Warn("zamanlanmış tarama başarısız", "err", err)
			}
		}()
	}
}

// applyFiles, yapılandırma dosyalarını istenen içeriğe getirir (sapma varsa düzeltir).
func (a *Agent) applyFiles(raw json.RawMessage) (bad []string) {
	s, err := dec[struct {
		Files []struct{ Path, Content, Mode string } `json:"files"`
	}](raw)
	if err != nil {
		return []string{"Dosya ayarları okunamadı"}
	}
	for _, f := range s.Files {
		if !filepath.IsAbs(f.Path) {
			bad = append(bad, f.Path+": tam yol olmalı")
			continue
		}
		mode := os.FileMode(0o644)
		if m, err := strconv.ParseUint(f.Mode, 8, 32); err == nil && f.Mode != "" {
			mode = os.FileMode(m) & 0o777
		}
		cur, err := os.ReadFile(f.Path)
		if st, e := os.Stat(f.Path); err == nil && e == nil && bytes.Equal(cur, []byte(f.Content)) && (osName() == "windows" || st.Mode().Perm() == mode) {
			continue
		}
		if err := atomicWrite(f.Path, []byte(f.Content), mode); err != nil {
			bad = append(bad, tr("%s yazılamadı", f.Path))
			a.Log.Error("yapılandırma dosyası yazılamadı", "path", f.Path, "err", err)
		}
	}
	return
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".lms-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
