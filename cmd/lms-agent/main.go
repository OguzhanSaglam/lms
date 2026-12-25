// lms-agent: uç nokta agent'ı.
package main

import (
	"context"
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

	"github.com/kurum/lms/internal/agent"
)

func osName() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("kullanım: lms-agent install --server URL --code KOD [--ca ca.pem] | run | uninstall | status")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "veri klasörü")
	server := fs.String("server", "", "agent-gateway adresi, ör. https://agent.kurum.local")
	code := fs.String("code", "", "kayıt kodu")
	ca := fs.String("ca", "", "CA sertifikası dosyası")
	noService := fs.Bool("no-service", false, "yalnızca kaydet, servis kurma")
	_ = fs.Parse(args[1:])
	switch args[0] {
	case "capture-helper":
		return agent.CaptureHelper(context.Background(), os.Stdin, os.Stdout)
	case "install":
		if *server == "" || *code == "" {
			return errors.New("--server ve --code gerekli")
		}
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return err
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
		n := agent.Native()
		id, key, err := agent.Enroll(context.Background(), *server, string(pem), *code, map[string]any{"serial_number": n.Serial(), "os_info": map[string]string{"type": osName(), "version": n.OSVersion()}})
		if err != nil {
			return err
		}
		if err := agent.SaveIdentity(*dir, id, key); err != nil {
			return err
		}
		fmt.Println("Cihaz kaydedildi:", id.DeviceID)
		if *noService {
			return nil
		}
		return installService(*dir)
	case "uninstall":
		if err := uninstallService(); err != nil {
			fmt.Fprintln(os.Stderr, "uyarı:", err)
		}
		return os.RemoveAll(*dir)
	case "status":
		id, _, err := agent.LoadIdentity(*dir)
		if err != nil {
			return errors.New("cihaz kayıtlı değil")
		}
		fmt.Printf("Sürüm: %s\nCihaz: %s\nSunucu: %s\n", agent.Version, id.DeviceID, id.Server)
		return nil
	case "run":
		return serve(*dir)
	}
	return errors.New("bilinmeyen komut: " + args[0])
}

// loop, agent'ı ctx bitene ya da cihaz emekliye ayrılana kadar çalıştırır.
func loop(ctx context.Context, dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 20<<20 { // basit döndürme: açılışta 20 MB üstü sıfırlanır
		_ = f.Truncate(0)
	}
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(f, os.Stderr), nil))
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
