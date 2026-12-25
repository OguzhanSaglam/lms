// lms: tüm sunucu servislerinin tek ikili dosyası. Her servis ayrı süreç (ve ayrı container) olarak çalışır.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // küçük imajlarda saat dilimi verisi bulunmaz

	"github.com/kurum/lms/internal/platform"
	"github.com/kurum/lms/internal/setup"
	"github.com/kurum/lms/internal/svc"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func usage() error {
	names := []string{}
	for n := range svc.All {
		names = append(names, n)
	}
	sort.Strings(names)
	return errors.New("kullanım:\n  lms <servis>                 servisi çalıştırır\n  lms migrate up|down <servis> veritabanı şemasını ilerletir ya da son adımı geri alır\n  lms init <klasör>            CA, gateway sertifikası ve gizli anahtarları üretir\n  lms sign-agent <update-key.pem> <dosya> <sürüm> <os/arch>  agent güncellemesini imzalar\n  lms health [adres]           hazırlık kontrolü (container healthcheck)\nservisler: " + strings.Join(names, ", "))
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "health":
		u := "http://127.0.0.1:8080/readyz"
		if len(args) > 1 {
			u = args[1]
		}
		r, err := (&http.Client{Timeout: 4 * time.Second}).Get(u)
		if err != nil {
			return err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 200))
			return fmt.Errorf("hazır değil: %d %s", r.StatusCode, b)
		}
		return nil
	case "init":
		if len(args) != 2 {
			return usage()
		}
		return setup.Init(args[1], os.Stdout)
	}
	if args[0] == "sign-agent" {
		if len(args) != 5 {
			return usage()
		}
		sig, err := setup.SignAgent(args[1], args[2], args[3], args[4])
		if err == nil {
			fmt.Println(sig)
		}
		return err
	}
	cfg, err := platform.EnvConfig()
	if err != nil {
		return err
	}
	if args[0] == "migrate" {
		if len(args) != 3 || svc.All[args[2]].Name == "" {
			return usage()
		}
		s := svc.All[args[2]]
		if s.Migrations == nil {
			return errors.New(s.Name + " veritabanı kullanmaz")
		}
		if err := cfg.Need("DATABASE_URL"); err != nil {
			return err
		}
		db, err := platform.OpenDB(ctx, cfg["DATABASE_URL"], 2)
		if err != nil {
			return err
		}
		defer db.Close()
		if args[1] == "down" {
			n, err := platform.MigrateDown(ctx, db, s.Migrations)
			if err == nil {
				fmt.Println("geri alındı:", n)
			}
			return err
		}
		return platform.Migrate(ctx, db, s.Migrations)
	}
	s, ok := svc.All[args[0]]
	if !ok {
		return usage()
	}
	return platform.Run(ctx, s, cfg)
}
