package patch

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

func (s *svc) syncFeeds(ctx context.Context) error {
	fs, err := p.IntoAll[struct{ ID string }](ctx, s.DB, "SELECT id FROM patch_feeds WHERE is_active")
	if err != nil {
		return err
	}
	for _, f := range fs {
		if err := s.syncFeed(ctx, f.ID); err != nil {
			s.Log.ErrorContext(ctx, "katalog eşitlenemedi", "feed", f.ID, "err", err)
		}
	}
	return nil
}

func (s *svc) syncFeed(ctx context.Context, id string) (err error) {
	var f struct {
		Name    string            `json:"name"`
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		OS      string            `json:"os_type"`
		Options map[string]string `json:"options"`
	}
	if err := p.Into(ctx, s.DB, &f, "SELECT name,type,url,os_type,options FROM patch_feeds WHERE id=$1", id); err != nil {
		return err
	}
	n := 0
	defer func() {
		st, msg := "ok", ""
		if err != nil {
			st, msg = "error", err.Error()
		}
		_, _ = s.DB.Exec(context.WithoutCancel(ctx), "UPDATE patch_feeds SET last_sync_at=now(), status=$2, last_error=$3, patch_count=CASE WHEN $2='ok' THEN $4 ELSE patch_count END WHERE id=$1", id, st, msg, n)
	}()
	u := strings.ReplaceAll(f.URL, "{month}", time.Now().UTC().Format("2006-Jan")) // MSRC aylık belge adı
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json, */*")
	r, err := (&http.Client{Transport: s.HTTP.Transport, Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("katalog sunucusu %d döndürdü", r.StatusCode)
	}
	body := io.LimitReader(r.Body, 512<<20)
	var ps []Patch
	switch f.Type {
	case "json":
		var d struct {
			Patches []Patch `json:"patches"`
		}
		err = json.NewDecoder(body).Decode(&d)
		ps = d.Patches
	case "msrc":
		ps, err = ParseMSRC(body)
	case "apt":
		ps, err = ParseAPT(body, strings.HasSuffix(u, ".gz"), f.Options["affected_os"], f.Options["severity"])
	}
	if err != nil {
		return fmt.Errorf("katalog okunamadı: %w", err)
	}
	return s.Tx(ctx, func(tx pgx.Tx) error {
		for _, x := range ps {
			if s.Cfg["LMS_LANG"] == "en" { // ayrıştırıcıların ürettiği başlıklar
				x.Title = strings.NewReplacer("Windows güvenlik güncelleştirmesi", "Windows security update", " güvenlik güncellemesi", " security update").Replace(x.Title)
			}
			if x.OS == "" {
				x.OS = f.OS
			}
			if _, err := s.upsert(ctx, tx, x, f.Name); err != nil {
				return fmt.Errorf("%s: %w", x.VendorID, err)
			}
			n++
		}
		return p.Emit(ctx, tx, p.TopicPatchCatalog, id, map[string]string{"os_type": f.OS})
	})
}

var kbRe = regexp.MustCompile(`^\d{6,8}$`)

// ParseMSRC, Microsoft güvenlik güncelleştirmesi (CVRF JSON) belgesini KB başına tek yamaya indirger.
func ParseMSRC(r io.Reader) ([]Patch, error) {
	var d struct {
		Tracking struct {
			Current string `json:"CurrentReleaseDate"`
		} `json:"DocumentTracking"`
		Vuln []struct {
			CVE     string
			Title   struct{ Value string }
			Threats []struct {
				Type        int
				Description struct{ Value string }
			}
			Scores []struct {
				Base float64 `json:"BaseScore"`
			} `json:"CVSSScoreSets"`
			Fixes []struct {
				Type         int
				SubType      string
				Description  struct{ Value string }
				Supercedence string
			} `json:"Remediations"`
		} `json:"Vulnerability"`
	}
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, err
	}
	by, order := map[string]*Patch{}, []string{}
	for _, v := range d.Vuln {
		cvss, expl := 0.0, false
		for _, s := range v.Scores {
			cvss = max(cvss, s.Base)
		}
		for _, t := range v.Threats {
			expl = expl || strings.Contains(t.Description.Value, "Exploited:Yes")
		}
		for _, f := range v.Fixes {
			kb := f.Description.Value
			if !kbRe.MatchString(kb) || !strings.Contains(f.SubType, "Security") && f.SubType != "Monthly Rollup" {
				continue
			}
			x := by[kb]
			if x == nil {
				det, _ := json.Marshal(Detection{Type: "kb", Name: "KB" + kb})
				x = &Patch{VendorID: "KB" + kb, Title: "Windows güvenlik güncelleştirmesi KB" + kb, OS: "windows", Detection: det}
				if len(d.Tracking.Current) >= 10 {
					x.Released = d.Tracking.Current[:10]
				}
				by[kb] = x
				order = append(order, kb)
			}
			if f.Supercedence != "" && kbRe.MatchString(f.Supercedence) && !contains(x.Supersedes, "KB"+f.Supercedence) {
				x.Supersedes = append(x.Supersedes, "KB"+f.Supercedence)
			}
			if !contains(x.CVEs, v.CVE) {
				x.CVEs = append(x.CVEs, v.CVE)
			}
			x.CVSS, x.Exploited = max(x.CVSS, cvss), x.Exploited || expl
		}
	}
	out := make([]Patch, 0, len(order))
	for _, k := range order {
		x := by[k]
		x.Severity = severityOf(x.CVSS)
		out = append(out, *x)
	}
	return out, nil
}

func contains(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

// ParseAPT, Debian/Ubuntu "Packages" dizinini okur. Güvenlik deposu (…-security) için kullanılır:
// dizindeki her paket, "bu sürümden eskisi eksik yamadır" anlamına gelir.
func ParseAPT(r io.Reader, gz bool, affected, severity string) ([]Patch, error) {
	if gz {
		g, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		defer g.Close()
		r = g
	}
	if severity == "" {
		severity = "high"
	}
	cvss := map[string]float64{"critical": 9, "high": 7, "medium": 4, "low": 1}[severity]
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	latest, order := map[string]Patch{}, []string{}
	f := map[string]string{}
	flush := func() {
		if n, v := f["Package"], f["Version"]; n != "" && v != "" {
			prev, ok := latest[n]
			var pd Detection
			_ = json.Unmarshal(prev.Detection, &pd)
			if !ok {
				order = append(order, n)
			}
			if !ok || p.CompareDebian(v, pd.FixedVersion) > 0 {
				det, _ := json.Marshal(Detection{"dpkg", n, v})
				latest[n] = Patch{VendorID: n + " " + v, Title: n + " güvenlik güncellemesi", Severity: severity, CVSS: cvss, OS: "linux", AffectedOS: affected, Detection: det}
			}
		}
		f = map[string]string{}
	}
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(l, ": "); ok && l[0] != ' ' {
			f[k] = v
		}
	}
	flush()
	out := make([]Patch, 0, len(order))
	for _, n := range order {
		out = append(out, latest[n])
	}
	return out, sc.Err()
}
