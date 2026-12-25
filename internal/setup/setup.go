// Package setup, ilk kurulum için sertifika ve gizli anahtar üretir.
package setup

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kurum/lms/internal/pki"
	"github.com/kurum/lms/internal/platform"
)

func Secret() string {
	b := make([]byte, 36)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func MasterKey(id string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return id + ":" + base64.StdEncoding.EncodeToString(b)
}

// Init, klasöre CA, gateway sertifikası, agent güncelleme imza anahtarı ile servislerin gizli ayar dosyalarını (*.env) yazar. Var olan dosyanın üzerine yazmaz.
func Init(dir string, out io.Writer) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	write := func(name string, b []byte, mode os.FileMode) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return fmt.Errorf("%s yazılamadı (var olan anahtarların üzerine yazılmaz): %w", name, err)
		}
		defer f.Close()
		_, err = f.Write(b)
		return err
	}
	ca, caKey, err := pki.NewCA("LMS Cihaz Otoritesi", 10)
	if err != nil {
		return err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	hosts := []string{"localhost", "127.0.0.1", "agent-gateway"}
	if h := os.Getenv("AGENT_HOSTS"); h != "" { // ör. agent.kurum.local,10.0.0.5
		hosts = append(hosts, strings.Split(h, ",")...)
	}
	webHosts := []string{"localhost", "127.0.0.1"}
	if h := os.Getenv("CONSOLE_HOSTS"); h != "" { // ör. lms.kurum.local
		webHosts = append(webHosts, strings.Split(h, ",")...)
	}
	wk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	_, web, err := ca.Issue(&wk.PublicKey, "lms-console", pki.KindServer, webHosts, 2*365*24*time.Hour)
	if err != nil {
		return err
	}
	webKey, err := pki.KeyPEM(wk)
	if err != nil {
		return err
	}
	_, gw, err := ca.Issue(&k.PublicKey, "agent-gateway", pki.KindServer, hosts, 2*365*24*time.Hour)
	if err != nil {
		return err
	}
	gwKey, err := pki.KeyPEM(k)
	if err != nil {
		return err
	}
	upPub, upPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	upKey, err := pki.KeyPEM(upPriv)
	if err != nil {
		return err
	}
	pg, app, redis, s3u, s3p := Secret(), Secret(), Secret(), "lms", Secret()
	cluster := make([]byte, 16)
	_, _ = rand.Read(cluster)
	// Her dosya yalnızca ihtiyacı olan konteynere verilir: kasa anahtarını sadece pam, imza anahtarını sadece identity görür.
	envs := map[string]string{
		"app.env":      fmt.Sprintf("SERVICE_KEY=%s\nDATA_KEY=%s\nAPP_DB_PASSWORD=%s\nREDIS_PASSWORD=%s\nS3_ACCESS_KEY=%s\nS3_SECRET_KEY=%s\nAGENT_UPDATE_PUBLIC_KEY=%s\n", Secret(), Secret(), app, redis, s3u, s3p, base64.StdEncoding.EncodeToString(upPub)),
		"identity.env": fmt.Sprintf("JWT_SIGNING_KEY=%s\n", Secret()),
		"pam.env":      fmt.Sprintf("PAM_MASTER_KEYS=%s\n", MasterKey("k1")),
		"infra.env":    fmt.Sprintf("POSTGRES_PASSWORD=%s\nAPP_DB_PASSWORD=%s\nREDIS_PASSWORD=%s\nMINIO_ROOT_USER=%s\nMINIO_ROOT_PASSWORD=%s\nKAFKA_CLUSTER_ID=%s\n", pg, app, redis, s3u, s3p, base64.RawURLEncoding.EncodeToString(cluster)),
	}
	for _, f := range []struct {
		n string
		b []byte
		m os.FileMode
	}{{"ca.pem", ca.PEM, 0o644}, {"ca-key.pem", caKey, 0o600}, {"gateway.pem", gw, 0o644}, {"gateway-key.pem", gwKey, 0o600}, {"console.pem", web, 0o644}, {"console-key.pem", webKey, 0o600},
		{"update-key.pem", upKey, 0o600}, {"update-pub.b64", []byte(base64.StdEncoding.EncodeToString(upPub) + "\n"), 0o644}} {
		if err := write(f.n, f.b, f.m); err != nil {
			return err
		}
	}
	for n, v := range envs {
		if err := write(n, []byte(v), 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Anahtarlar %s klasörüne yazıldı. ca-key.pem, update-key.pem ve *.env dosyalarını yedekleyin ve Git'e eklemeyin.\n", dir)
	return nil
}

// SignAgent, derlenmiş agent dosyasını çevrimdışı güncelleme anahtarıyla imzalar (base64 döner).
func SignAgent(keyPath, file, version, target string) (string, error) {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("anahtar PEM değil")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return "", err
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return "", errors.New("güncelleme anahtarı Ed25519 olmalı")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, platform.AgentUpdateMessage(target, version, hex.EncodeToString(h.Sum(nil))))), nil
}
