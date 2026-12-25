// lms-node: şube içerik (dağıtım) sunucusu.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kurum/lms/internal/agent"
	"github.com/kurum/lms/internal/node"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func run() error {
	server := flag.String("server", env("LMS_SERVER", ""), "agent-gateway adresi, ör. https://agent.kurum.local")
	code := flag.String("code", env("LMS_ENROLL_CODE", ""), "ilk kurulumda kayıt kodu")
	ca := flag.String("ca", env("LMS_CA", ""), "CA sertifikası dosyası (ca.pem)")
	lan := flag.String("lan-url", env("LMS_LAN_URL", ""), "cihazların erişeceği adres, ör. https://dn-izmir.kurum.local:8384")
	listen := flag.String("listen", env("LMS_LISTEN", ":8384"), "yerel dinleme adresi")
	dir := flag.String("dir", env("LMS_DIR", "/var/lib/lms-node"), "veri klasörü")
	quota := flag.Int64("quota-gb", 100, "önbellek kotası (GB)")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	u, err := url.Parse(*lan)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("-lan-url https:// ile başlayan bir adres olmalı")
	}
	if _, err := os.Stat(filepath.Join(*dir, "identity.json")); err != nil {
		if *server == "" || *code == "" {
			return errors.New("ilk çalıştırmada -server ve -code gerekli")
		}
		var pem []byte
		if *ca != "" {
			if pem, err = os.ReadFile(*ca); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return err
		}
		id, key, err := agent.Enroll(ctx, *server, string(pem), *code, node.EnrollBody(*lan, []string{u.Hostname()}))
		if err != nil {
			return err
		}
		if err := agent.SaveIdentity(*dir, id, key); err != nil {
			return err
		}
	}
	n, err := node.New(*dir, *lan, *quota<<30, log)
	if err != nil {
		return err
	}
	return n.Run(ctx, *listen)
}
