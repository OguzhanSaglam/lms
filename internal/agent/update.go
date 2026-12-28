package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kurum/lms/internal/platform"
)

// update, agent'ın kendini güncellemesidir: hash + Ed25519 imza doğrulanır, dosya atomik değişir.
// Yeni sürüm sunucuya bağlanamazsa eski sürüme dönülür (confirmUpdate / Rollback).
func (a *Agent) update(ctx context.Context, t task) {
	p, err := dec[struct {
		Hash    string `json:"content_hash"`
		Version string `json:"version"`
		Sig     []byte `json:"signature"` // imzalanan: "lms-agent|<os>/<arch>|<sürüm>|<sha256>"
	}](t.Payload)
	fail := func(err error) { a.finish(t, Result{Exit: -1, Err: err}, nil) }
	if err != nil {
		fail(errors.New("Görev içeriği okunamadı"))
		return
	}
	var pend struct{ Task string }
	if a.st.get("update_pending", &pend) && pend.Task == t.ID {
		return // yeni sürümün sınanması ya da geri alma sürüyor; sonucu confirmUpdate bildirir
	}
	if Version == p.Version {
		a.finish(t, Result{Log: tr("Sürüm zaten %s", Version)}, nil)
		return
	}
	if err := VerifyUpdate(UpdateKey, p.Version, p.Hash, p.Sig); err != nil {
		fail(err)
		return
	}
	if platform.CompareVersions(p.Version, Version) < 0 { // imzalı olsa da açığı bilinen eski sürüme dönülmez
		fail(errors.New("Eski sürüme geçiş reddedildi"))
		return
	}
	file, err := a.client().Fetch(ctx, p.Hash, filepath.Join(a.Dir, "content"))
	if err != nil {
		a.retry(t, err)
		return
	}
	self, err := os.Executable()
	if err == nil {
		err = swapBinary(self, file)
	}
	if err != nil {
		fail(fmt.Errorf("Dosya değiştirilemedi: %w", err))
		return
	}
	_ = a.st.set("update_pending", map[string]any{"task": t.ID, "version": p.Version, "at": time.Now()})
	a.Log.Info("güncelleme yerleştirildi, yeniden başlatılıyor", "version", p.Version)
	os.Exit(10) // servis yöneticisi yeni sürümü başlatır
}

func VerifyUpdate(pub, version, hash string, sig []byte) error {
	k, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return errors.New("Agent güncelleme anahtarı olmadan derlenmiş")
	}
	if !ed25519.Verify(k, platform.AgentUpdateMessage(goTarget(), version, hash), sig) {
		return errors.New("Güncelleme imzası geçersiz")
	}
	return nil
}

func swapBinary(self, file string) error {
	old := self + ".old"
	_ = os.Remove(old)
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := os.WriteFile(self+".new", b, 0o755); err != nil {
		return err
	}
	if err := os.Rename(self, old); err != nil {
		return err
	}
	if err := os.Rename(self+".new", self); err != nil {
		_ = os.Rename(old, self)
		return err
	}
	return nil
}

// confirmUpdate, güncelleme sonrası ilk açılışta sunucuya ulaşmayı dener; 10 dakikada ulaşamazsa geri alır.
func (a *Agent) confirmUpdate() {
	var u struct {
		Task    string    `json:"task"`
		Version string    `json:"version"`
		At      time.Time `json:"at"`
	}
	if !a.st.get("update_pending", &u) || u.Task == "" {
		return
	}
	go func() {
		for i := 0; i < 40; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
			err := a.client().Do(ctx, "POST", "/refresh", map[string]any{"agent_version": Version}, nil)
			cancel()
			if err == nil {
				res := Result{Log: tr("Sürüm %s", Version)}
				if Version != u.Version {
					res.Err = errors.New(tr("beklenen sürüm %s, çalışan %s", u.Version, Version))
				}
				a.finish(task{ID: u.Task, Type: "agent.update"}, res, nil)
				_ = a.st.set("update_pending", map[string]any{})
				return
			}
			time.Sleep(15 * time.Second)
		}
		self, err := os.Executable()
		if err != nil {
			return
		}
		if _, err := os.Stat(self + ".old"); err == nil {
			a.Log.Error("yeni sürüm sunucuya ulaşamadı, eski sürüme dönülüyor")
			_ = os.Rename(self, self+".bad")
			_ = os.Rename(self+".old", self)
			_ = a.st.set("update_pending", map[string]any{"task": u.Task, "version": u.Version, "at": u.At})
			os.Exit(11)
		}
	}()
}
