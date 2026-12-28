// lms-agent: uç nokta agent'ı.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/kurum/lms/internal/agent"
)

func osName() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func main() {
	agent.SetLang(systemLang())
	if len(os.Args) > 1 && os.Args[1] == "capture-helper" {
		if len(os.Args) > 2 {
			agent.SetLang(os.Args[2])
		}
		if err := agent.CaptureHelper(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, agent.TrError(err)) // destek uzmanına iletilir
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, agent.Tr("hata")+":", agent.TrError(err))
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("kullanım: lms-agent install --server URL --code KOD [--ca ca.pem] | run | uninstall | status")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	tr := agent.Tr
	dir := fs.String("dir", defaultDir(), tr("veri klasörü"))
	server := fs.String("server", "", tr("agent-gateway adresi, ör. https://agent.kurum.local"))
	code := fs.String("code", "", tr("kayıt kodu"))
	ca := fs.String("ca", "", tr("CA sertifikası dosyası"))
	noService := fs.Bool("no-service", false, tr("yalnızca kaydet, servis kurma"))
	keep := fs.Bool("keep-binary", false, tr("program dosyasını silme (kurulum paketi siler)"))
	_ = fs.Parse(args[1:])
	switch args[0] {
	case "setup":
		// Kurulum paketi (pkg) bittikten sonra çağırır: kayıtlıysa servisi yeniler, setup.json bırakılmışsa kaydeder.
		if _, err := os.Stat(filepath.Join(*dir, "identity.json")); err == nil {
			return installService(*dir)
		}
		p := filepath.Join(*dir, "setup.json")
		b, err := os.ReadFile(p)
		if err != nil {
			return nil // elle kaydedilecek
		}
		var c struct{ Server, Code, CA string }
		if err := json.Unmarshal(b, &c); err != nil {
			return err
		}
		if err := enroll(*dir, c.Server, c.Code, c.CA); err != nil {
			return err
		}
		_ = os.Remove(p) // kod tekrar kullanılamasın
		return installService(*dir)
	case "install":
		if *server == "" || *code == "" {
			return errors.New("--server ve --code gerekli")
		}
		if _, err := os.Stat(filepath.Join(*dir, "identity.json")); err == nil {
			return errors.New("bu cihaz zaten kayıtlı; önce 'lms-agent uninstall' çalıştırın")
		}
		var pem []byte
		var err error
		if *ca != "" {
			if pem, err = os.ReadFile(*ca); err != nil {
				return err
			}
		}
		if err := enroll(*dir, *server, *code, string(pem)); err != nil {
			return err
		}
		if *noService {
			return nil
		}
		return installService(*dir)
	case "uninstall":
		if err := uninstallService(*keep); err != nil {
			fmt.Fprintln(os.Stderr, tr("uyarı")+":", agent.TrError(err))
		}
		// Kapanmakta olan süreç dosyaları kısa süre daha açık tutabilir (Windows açık dosyayı silmez).
		var err error
		for i := 0; i < 60; i++ {
			if err = os.RemoveAll(*dir); err == nil {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return err
	case "status":
		id, _, err := agent.LoadIdentity(*dir)
		if err != nil {
			return errors.New("cihaz kayıtlı değil")
		}
		fmt.Print(tr("Sürüm: %s\nCihaz: %s\nSunucu: %s\n", agent.Version, id.DeviceID, id.Server))
		return nil
	case "run":
		return serve(*dir)
	}
	return errors.New("bilinmeyen komut: " + args[0])
}

func enroll(dir, server, code, caPEM string) error {
	if err := agent.SecureDir(dir); err != nil {
		return err
	}
	n := agent.Native()
	id, key, err := agent.Enroll(context.Background(), server, caPEM, code, map[string]any{"serial_number": n.Serial(), "os_info": map[string]string{"type": osName(), "version": n.OSVersion()}})
	if err != nil {
		return err
	}
	if err := agent.SaveIdentity(dir, id, key); err != nil {
		return err
	}
	fmt.Println(agent.Tr("Cihaz kaydedildi: %s", id.DeviceID))
	return nil
}

// loop, agent'ı ctx bitene ya da cihaz emekliye ayrılana kadar çalıştırır.
func loop(ctx context.Context, dir string) error {
	if err := agent.SecureDir(dir); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 20<<20 { // basit döndürme: açılışta 20 MB üstü sıfırlanır
		_ = f.Truncate(0)
	}
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(f, os.Stderr), nil))
	slog.SetDefault(log)
	a, err := agent.New(dir, log, agent.Native())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.Quit = cancel
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func foreground(dir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return loop(ctx, dir)
}
