// lms-dev: geliştirme ortamı. Bütün servisleri tek süreçte çalıştırır; yalnızca PostgreSQL ve Redis ister.
// Kafka ve S3 yerine süreç içi karşılıkları kullanılır. Üretimde kullanmayın; üretim için infra/ klasörüne bakın.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/kurum/lms/internal/devstack"
	"github.com/kurum/lms/internal/setup"
)

func main() {
	pg := flag.String("pg", os.Getenv("LMS_TEST_PG"), "PostgreSQL yönetici bağlantısı")
	rd := flag.String("redis", os.Getenv("LMS_TEST_REDIS"), "Redis adresi")
	dir := flag.String("dir", ".dev", "anahtarlar ve dosyalar")
	port := flag.Int("port", 8080, "konsol ve API portu")
	gw := flag.Int("agent-port", 8443, "agent-gateway portu")
	console := flag.String("console", "console/dist", "derlenmiş konsol klasörü")
	email := flag.String("admin", "admin@kurum.local", "ilk yönetici e-postası")
	flag.Parse()
	if err := run(*pg, *rd, *dir, *console, *email, *port, *gw); err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func run(pg, rd, dir, console, email string, port, gw int) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pwFile := filepath.Join(dir, "admin-password")
	if _, err := os.Stat(pwFile); err != nil {
		if err := os.WriteFile(pwFile, []byte(setup.Secret()[:20]), 0o600); err != nil {
			return err
		}
	}
	pw, err := os.ReadFile(pwFile)
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(dir, "lms.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	st, err := devstack.Start(ctx, devstack.Options{PG: pg, Redis: rd, Dir: dir, Prefix: "lmsdev_", APIPort: port, GWPort: gw, Console: console, Log: logf, Extra: map[string]string{
		"BOOTSTRAP_ADMIN_EMAIL": email, "BOOTSTRAP_ADMIN_PASSWORD": string(pw), "COOKIE_INSECURE": "true", "ALLOW_UNSCANNED_PACKAGES": "true", "ALLOW_HTTP_FEEDS": "true", "ALLOW_HTTP_WEBHOOK": "true", "LMS_LANG": os.Getenv("LMS_LANG")}})
	if err != nil {
		return err
	}
	defer st.Close()
	fmt.Printf("Konsol:  %s\nAgent:   %s\nGiriş:   %s, parola %s dosyasında\nGünlük:  %s\n", st.API, st.Gateway, email, pwFile, logf.Name())
	<-ctx.Done()
	return nil
}
