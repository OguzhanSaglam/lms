package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kurum/lms/internal/pki"
	"github.com/kurum/lms/internal/platform"
)

// Identity, kayıt sonrası diskte saklanan cihaz kimliğidir.
type Identity struct {
	Server   string `json:"server"`
	DeviceID string `json:"device_id"`
	Kind     string `json:"kind"`
	CertPEM  string `json:"certificate_pem"`
	CAPEM    string `json:"ca_pem"`
	// UpdateKey, derlemede anahtar gömülmemişse kayıt sırasında sunucudan alınır ve sabitlenir.
	UpdateKey string `json:"update_key,omitempty"`
	Lang      string `json:"lang,omitempty"`
}

const identFile, keyFile = "identity.json", "device.key"

func writeSecure(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SaveIdentity, sertifikayı ve işletim sisteminin korumasıyla (Windows: DPAPI, diğerleri 0600) özel anahtarı yazar.
func SaveIdentity(dir string, id *Identity, key []byte) error {
	enc, err := protect(key)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(id, "", " ")
	if err := writeSecure(filepath.Join(dir, keyFile), enc); err != nil {
		return err
	}
	return writeSecure(filepath.Join(dir, identFile), b)
}

func LoadIdentity(dir string) (*Identity, []byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, identFile))
	if err != nil {
		return nil, nil, err
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, nil, err
	}
	enc, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, nil, err
	}
	key, err := unprotect(enc)
	return &id, key, err
}

func pool(extraPEM string) *x509.CertPool {
	p, err := x509.SystemCertPool()
	if err != nil || p == nil {
		p = x509.NewCertPool()
	}
	p.AppendCertsFromPEM([]byte(extraPEM))
	return p
}

// Enroll, tek kullanımlık kodla kaydolur. Özel anahtar cihazda üretilir ve cihazdan çıkmaz.
func Enroll(ctx context.Context, server, caPEM, code string, body map[string]any) (*Identity, []byte, error) {
	for n := 1; ; n++ {
		id, key, err := enroll(ctx, server, caPEM, code, body)
		var he *HTTPError
		// Toplu kurulumda aynı şubeden yüzlerce cihaz birden gelebilir; sunucu "yavaşla" derse vazgeçilmez.
		if n >= 40 || !errors.As(err, &he) || (he.Status != 429 && he.Status != 503) || !sleep(ctx, 5*time.Second+rand.N(15*time.Second), nil) {
			return id, key, err
		}
	}
}

func enroll(ctx context.Context, server, caPEM, code string, body map[string]any) (*Identity, []byte, error) {
	host, _ := os.Hostname()
	csr, key, err := pki.NewCSR(host)
	if err != nil {
		return nil, nil, err
	}
	if body["hostname"] == nil {
		body["hostname"] = host
	}
	body["enrollment_code"], body["csr_pem"] = code, string(csr)
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool(caPEM)}}}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(server, "/")+"/agent/v1/enroll", bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := c.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("sunucuya ulaşılamadı: %w", err)
	}
	defer r.Body.Close()
	id := Identity{}
	if err := decodeResp(r, &id); err != nil {
		return nil, nil, err
	}
	if _, err := tls.X509KeyPair([]byte(id.CertPEM), key); err != nil {
		return nil, nil, fmt.Errorf("sunucunun verdiği sertifika anahtarla eşleşmiyor: %w", err)
	}
	id.Server = strings.TrimSuffix(server, "/")
	return &id, key, nil
}

// HTTPError, sunucunun reddettiği isteği temsil eder.
type HTTPError struct {
	Status int
	Detail string
}

func (e *HTTPError) Error() string { return tr("sunucu %d: %s", e.Status, e.Detail) }

func decodeResp(r *http.Response, out any) error {
	if r.StatusCode >= 300 {
		var p platform.Problem
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&p)
		return &HTTPError{r.StatusCode, p.Detail}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, r.Body)
		return nil
	}
	return json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(out)
}

// Client, mTLS ile agent-gateway'e konuşan istemcidir.
type Client struct {
	Base string // https://agent.kurum.local/agent/v1
	HTTP *http.Client
	TLS  *tls.Config
	CA   string

	Throttle func(n int) // dağıtım sunucusunda bant genişliği sınırı ve WAN sayacı
}

func NewClient(id *Identity, key []byte) (*Client, error) {
	crt, err := tls.X509KeyPair([]byte(id.CertPEM), key)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool(id.CAPEM), Certificates: []tls.Certificate{crt}}
	return &Client{Base: id.Server + "/agent/v1", CA: id.CAPEM, TLS: cfg, HTTP: &http.Client{Timeout: 60 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}}}, nil
}

func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, ok := in.([]byte)
		if !ok {
			var err error
			if b, err = json.Marshal(in); err != nil {
				return err
			}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	return decodeResp(r, out)
}

var errHash = errors.New("içerik hash'i uyuşmuyor")

// Fetch, içeriği önce şube dağıtım sunucusundan, olmazsa merkezden indirir. Yarım kalan indirme
// HTTP Range ile sürer; SHA-256 doğrulanmadan dosya asıl adını almaz.
func (c *Client) Fetch(ctx context.Context, hash, dir string) (string, error) {
	if !platform.IsSHA256(hash) {
		return "", errors.New("geçersiz içerik kimliği")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	final := filepath.Join(dir, hash)
	if ok, _ := verify(final, hash); ok {
		return final, nil
	}
	var tok struct {
		URL  string `json:"download_url"`
		Node string `json:"distribution_node_url"`
	}
	if err := c.Do(ctx, "POST", "/content/token", map[string]string{"content_hash": hash}, &tok); err != nil {
		return "", err
	}
	// Uzun indirmede toplam süre sınırı yok; veri akmıyorsa ctx/boşta kalma süresi keser.
	lan := &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 10 * time.Minute}}
	defer lan.CloseIdleConnections()
	wan := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool(c.CA)}, ResponseHeaderTimeout: time.Minute}}
	defer wan.CloseIdleConnections()
	var err error
	if tok.Node != "" {
		if err = c.download(ctx, lan, strings.TrimSuffix(tok.Node, "/")+"/content/"+hash, final+".part"); err == nil {
			if ok, _ := verify(final+".part", hash); ok {
				return final, os.Rename(final+".part", final)
			}
			_ = os.Remove(final + ".part")
		}
	}
	if err = c.download(ctx, wan, tok.URL, final+".part"); err != nil {
		return "", err
	}
	if ok, e := verify(final+".part", hash); !ok {
		_ = os.Remove(final + ".part")
		if e != nil {
			return "", e
		}
		return "", errHash
	}
	return final, os.Rename(final+".part", final)
}

func verify(path, hash string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == hash, nil
}

func (c *Client) download(ctx context.Context, hc *http.Client, url, part string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	have, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	r, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	switch r.StatusCode {
	case 200: // sunucu Range desteklemiyorsa baştan yaz
		if _, err := f.Seek(0, 0); err != nil {
			return err
		}
		if err := f.Truncate(0); err != nil {
			return err
		}
	case 206:
	case 416: // dosya zaten tam olabilir; hash denetimi karar verir
		return nil
	default:
		return errors.New(tr("indirme %d", r.StatusCode))
	}
	idle := time.AfterFunc(2*time.Minute, cancel)
	defer idle.Stop()
	buf := make([]byte, 256<<10)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			idle.Reset(2 * time.Minute)
			if _, e := f.Write(buf[:n]); e != nil {
				return e
			}
			if c.Throttle != nil {
				c.Throttle(n)
			}
		}
		if err == io.EOF {
			return f.Sync()
		} else if err != nil {
			return err
		}
	}
}
