package platform

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// S3, SigV4 imzalı küçük bir S3 istemcisidir (AWS ve uyumlu depolar, path-style).
type S3 struct {
	Endpoint, Public, Bucket, Region, Access, Secret string
	Client                                           *http.Client
	now                                              func() time.Time
}

func (a *App) S3() (*S3, error) {
	if err := a.Cfg.Need("S3_ENDPOINT", "S3_ACCESS_KEY", "S3_SECRET_KEY"); err != nil {
		return nil, err
	}
	ep := strings.TrimSuffix(a.Cfg["S3_ENDPOINT"], "/")
	return &S3{Endpoint: ep, Public: strings.TrimSuffix(a.Cfg.Str("S3_PUBLIC_ENDPOINT", ep), "/"),
		Bucket: a.Cfg.Str("S3_BUCKET", "lms-content"), Region: a.Cfg.Str("S3_REGION", "us-east-1"),
		Access: a.Cfg["S3_ACCESS_KEY"], Secret: a.Cfg["S3_SECRET_KEY"], Client: &http.Client{Transport: a.HTTP.Transport}, now: time.Now}, nil
}

func hmacSum(k []byte, s string) []byte {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(s))
	return h.Sum(nil)
}
func shaHex(b string) string { s := sha256.Sum256([]byte(b)); return hex.EncodeToString(s[:]) }

func s3Escape(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~/", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (s *S3) sign(t time.Time, canonical string) (scope, sig string) {
	d := t.Format("20060102")
	scope = d + "/" + s.Region + "/s3/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + t.Format("20060102T150405Z") + "\n" + scope + "\n" + shaHex(canonical)
	k := hmacSum(hmacSum(hmacSum(hmacSum([]byte("AWS4"+s.Secret), d), s.Region), "s3"), "aws4_request")
	return scope, hex.EncodeToString(hmacSum(k, sts))
}

func (s *S3) path(key string) string {
	if key == "" {
		return "/" + s.Bucket
	}
	return "/" + s.Bucket + "/" + s3Escape(key)
}

func (s *S3) do(ctx context.Context, method, key string, body io.Reader, size int64, hash string, hdr map[string]string) (*http.Response, error) {
	u, err := url.Parse(s.Endpoint + s.path(key))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	if hash == "" {
		hash = "UNSIGNED-PAYLOAD"
	}
	t := s.now().UTC()
	h := map[string]string{"host": u.Host, "x-amz-date": t.Format("20060102T150405Z"), "x-amz-content-sha256": hash}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("x-amz-date", h["x-amz-date"])
	req.Header.Set("x-amz-content-sha256", hash)
	names := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + h[n] + "\n")
	}
	signed := strings.Join(names, ";")
	scope, sig := s.sign(t, strings.Join([]string{method, u.EscapedPath(), "", ch.String(), signed, hash}, "\n"))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", s.Access, scope, signed, sig))
	return s.Client.Do(req)
}

func drain(r *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
	r.Body.Close()
	return string(b)
}

func (s *S3) EnsureBucket(ctx context.Context) error {
	r, err := s.do(ctx, "HEAD", "", nil, 0, shaHex(""), nil)
	if err != nil {
		return fmt.Errorf("object storage erişilemiyor: %w", err)
	}
	drain(r)
	if r.StatusCode == 200 {
		return nil
	}
	if r, err = s.do(ctx, "PUT", "", nil, 0, shaHex(""), nil); err != nil {
		return err
	}
	if msg := drain(r); r.StatusCode >= 300 && r.StatusCode != 409 {
		return fmt.Errorf("bucket oluşturulamadı: %d %s", r.StatusCode, msg)
	}
	return nil
}

func (s *S3) Put(ctx context.Context, key string, body io.Reader, size int64, sha string) error {
	r, err := s.do(ctx, "PUT", key, body, size, sha, nil)
	if err != nil {
		return err
	}
	if msg := drain(r); r.StatusCode != 200 {
		return fmt.Errorf("nesne yazılamadı: %d %s", r.StatusCode, msg)
	}
	return nil
}

func (s *S3) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	r, err := s.do(ctx, "GET", key, nil, 0, shaHex(""), nil)
	if err != nil {
		return nil, 0, err
	}
	if r.StatusCode != 200 {
		drain(r)
		if r.StatusCode == 404 {
			return nil, 0, NotFound("İçerik")
		}
		return nil, 0, fmt.Errorf("nesne okunamadı: %d", r.StatusCode)
	}
	return r.Body, r.ContentLength, nil
}

// Open, içeriği (varsa Range başlığıyla) akış olarak döndürür; yanıt başlıkları çağırana aittir.
func (s *S3) Open(ctx context.Context, key, rng string) (*http.Response, error) {
	var h map[string]string
	if rng != "" {
		h = map[string]string{"Range": rng}
	}
	return s.do(ctx, "GET", key, nil, 0, shaHex(""), h)
}

func (s *S3) Delete(ctx context.Context, key string) error {
	r, err := s.do(ctx, "DELETE", key, nil, 0, shaHex(""), nil)
	if err != nil {
		return err
	}
	drain(r)
	if r.StatusCode >= 300 && r.StatusCode != 404 {
		return fmt.Errorf("nesne silinemedi: %d", r.StatusCode)
	}
	return nil
}

// PresignGet, süreli indirme adresi üretir. Trafik uygulama sunucusundan değil depodan akar.
func (s *S3) PresignGet(key string, ttl time.Duration) string {
	t := s.now().UTC()
	u, _ := url.Parse(s.Public + s.path(key))
	q := map[string]string{
		"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Date": t.Format("20060102T150405Z"),
		"X-Amz-Credential": s.Access + "/" + t.Format("20060102") + "/" + s.Region + "/s3/aws4_request",
		"X-Amz-Expires":    strconv.Itoa(int(ttl.Seconds())), "X-Amz-SignedHeaders": "host",
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + strings.ReplaceAll(s3Escape(q[k]), "/", "%2F")
	}
	qs := strings.Join(parts, "&")
	_, sig := s.sign(t, strings.Join([]string{"GET", u.EscapedPath(), qs, "host:" + u.Host + "\n", "host", "UNSIGNED-PAYLOAD"}, "\n"))
	return u.Scheme + "://" + u.Host + u.EscapedPath() + "?" + qs + "&X-Amz-Signature=" + sig
}

// ContentKey, içerik adresli depoda nesne anahtarıdır.
func ContentKey(hash string) string { return "sha256/" + hash }

func IsSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}
