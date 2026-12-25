// Package platform, tüm LMS servislerinin ortak çalışma zamanıdır: yapılandırma,
// HTTP, kimlik doğrulama, veritabanı, olay hattı (outbox) ve denetim.
package platform

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config, servis yapılandırmasıdır. Ortam değişkenlerinden ya da testlerde map'ten beslenir.
type Config map[string]string

// EnvConfig ortam değişkenlerini okur. KEY_FILE tanımlıysa değer dosyadan alınır
// (Docker/K8s secret mount deseni).
func EnvConfig() (Config, error) {
	c := Config{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		c[k] = v
	}
	for k, path := range c {
		name, ok := strings.CutSuffix(k, "_FILE")
		if !ok || path == "" || c[name] != "" || strings.HasPrefix(k, "SSL_") {
			continue
		}
		if b, err := os.ReadFile(path); err == nil {
			c[name] = strings.TrimSpace(string(b))
		} else if strings.HasPrefix(path, "/run/secrets/") {
			return nil, fmt.Errorf("%s okunamadı: %w", k, err)
		}
	}
	return c, nil
}

func (c Config) Str(k, def string) string {
	if v := c[k]; v != "" {
		return v
	}
	return def
}

func (c Config) Int(k string, def int) int {
	if n, err := strconv.Atoi(c[k]); err == nil {
		return n
	}
	return def
}

func (c Config) Bool(k string, def bool) bool {
	if b, err := strconv.ParseBool(c[k]); err == nil {
		return b
	}
	return def
}

func (c Config) Dur(k string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(c[k]); err == nil {
		return d
	}
	return def
}

// Need, zorunlu ayarları doğrular; eksikleri tek hatada toplar.
func (c Config) Need(keys ...string) error {
	var missing []string
	for _, k := range keys {
		if c[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("zorunlu ayar eksik: %s", strings.Join(missing, ", "))
	}
	return nil
}

// With, üzerine yazılmış bir kopya döndürür.
func (c Config) With(kv ...string) Config {
	n := Config{}
	for k, v := range c {
		n[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		n[kv[i]] = kv[i+1]
	}
	return n
}

// Connections, parola ayrı bir gizli dosyadan geldiğinde bağlantı adreslerini kurar; böylece adres ve parola
// aynı yerde tutulmak zorunda kalmaz. DATABASE_URL ve REDIS_URL verilmişse onlara dokunmaz.
func (c Config) Connections(service string) Config {
	c = c.With()
	if h := c["DB_HOST"]; c["DATABASE_URL"] == "" && h != "" {
		n := strings.ReplaceAll(service, "-", "_")
		u := url.URL{Scheme: "postgres", Host: h, Path: "/" + c.Str("DB_NAME", n), User: url.UserPassword(c.Str("DB_USER", n), c["APP_DB_PASSWORD"]), RawQuery: "sslmode=" + c.Str("DB_SSLMODE", "prefer")}
		c["DATABASE_URL"] = u.String()
	}
	if h := c["REDIS_ADDR"]; c["REDIS_URL"] == "" && h != "" {
		u := url.URL{Scheme: c.Str("REDIS_SCHEME", "redis"), Host: h, Path: "/0", User: url.UserPassword("", c["REDIS_PASSWORD"])}
		c["REDIS_URL"] = u.String()
	}
	return c
}
