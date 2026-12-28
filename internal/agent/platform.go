package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/kurum/lms/internal/platform"
)

type Software struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date,omitempty"`
	Source      string `json:"source"`
}

type User struct {
	Username string `json:"username"`
	Primary  bool   `json:"is_primary"`
}

type Proc struct {
	PID     int
	Name    string
	Parent  string
	Cmdline string
	User    string
}

type Detection struct {
	Type         string `json:"type"`
	Name         string `json:"name"`
	FixedVersion string `json:"fixed_version"`
}

type Result struct {
	Exit   int
	Log    string
	Reboot bool
	Err    error
}

var errUnsupported = errors.New("bu işletim sisteminde desteklenmiyor")

// Platform, işletim sistemine özgü işlemlerdir.
type Platform interface {
	Facts() (hw, osInfo, network map[string]any)
	Serial() string
	OSVersion() string
	Users() []User
	Software(ctx context.Context) ([]Software, error)
	// Hotfixes, kurulu işletim sistemi güncellemeleridir (Windows KB'leri); pending: yeniden başlatma bekleyenler.
	Hotfixes(ctx context.Context) (installed map[string]bool, pending bool, err error)
	InstallPackage(ctx context.Context, typ, file, args string) Result
	UninstallPackage(ctx context.Context, typ, name, file, args string) Result
	InstallPatch(ctx context.Context, vendorID string, d Detection, install map[string]string, file string) Result
	UninstallPatch(ctx context.Context, vendorID string, d Detection) Result
	Reboot(minutes int, msg string) error
	NotifyUser(title, msg string)
	Isolate(ctx context.Context, on bool, serverHosts []string) error
	Kill(pid int) error
	SetPassword(ctx context.Context, user, pw string) error
	// Enforce, güvenlik ayarlarını uygular ve sağlanamayanları açıklar.
	Enforce(ctx context.Context, set map[string]any) (violations []string)
	BlockUSB(ctx context.Context, block bool) (blockedNow []string, err error)
	Processes() ([]Proc, error)
	CommandLine(pid int) string
	Health(ctx context.Context) map[string]any
	Consent(ctx context.Context, admin, reason string, recorded bool) (granted bool, user string)
	// Capture, ekranı yakalayan yardımcı süreci etkin kullanıcının oturumunda başlatır.
	Capture(ctx context.Context) (*capture, error)
}

var errNoDesktop = errors.New("açık bir masaüstü oturumu yok")

// capture, çalışan yakalama yardımcısıdır: In'e girdi olayları yazılır, Out'tan kareler, Err'den kullanıcıya gösterilecek uyarılar okunur.
type capture struct {
	In   io.WriteCloser
	Out  io.ReadCloser
	Err  io.ReadCloser
	Stop func()
}

func startCapture(c *exec.Cmd) (*capture, error) {
	in, e1 := c.StdinPipe()
	out, e2 := c.StdoutPipe()
	er, e3 := c.StderrPipe()
	if err := errors.Join(e1, e2, e3); err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &capture{In: in, Out: out, Err: er, Stop: func() { _ = in.Close(); _ = c.Process.Kill(); _ = c.Wait() }}, nil
}

// withExt, dosyaya kurucuların beklediği uzantıyı verir: Windows uzantısız .exe çalıştırmaz, macOS uzantısız .pkg açmaz.
func withExt(file, ext string) (string, error) {
	if file == "" || ext == "" || strings.EqualFold(filepath.Ext(file), ext) {
		return file, nil
	}
	return file + ext, os.Rename(file, file+ext)
}

func run(ctx context.Context, timeout time.Duration, stdin string, name string, args ...string) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	c.WaitDelay = 10 * time.Second
	var b bytes.Buffer
	c.Stdout, c.Stderr = &b, &b
	err := c.Run()
	r := Result{Log: tail(b.String(), 48<<10)}
	var ee *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		r.Exit, r.Err = -1, errors.New(tr("%s süre sınırını aştı", name))
	case errors.As(err, &ee):
		r.Exit = ee.ExitCode()
		r.Err = errors.New(tr("çıkış kodu %d", r.Exit))
	case err != nil:
		r.Exit, r.Err = -1, err
	}
	return r
}

func out(ctx context.Context, name string, args ...string) string {
	r := run(ctx, time.Minute, "", name, args...)
	if r.Err != nil {
		return ""
	}
	return strings.TrimSpace(r.Log)
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func dec[T any](b []byte) (T, error) { var v T; err := json.Unmarshal(b, &v); return v, err }

// split, kurulum parametrelerini kabuk çalıştırmadan ayırır; tırnaklı değerler korunur.
func split(s string) []string {
	var out []string
	var cur strings.Builder
	q, in := rune(0), false
	for _, r := range s {
		switch {
		case q != 0 && r == q:
			q = 0
		case q == 0 && (r == '"' || r == '\''):
			q, in = r, true
		case q == 0 && (r == ' ' || r == '\t'):
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

const (
	absent  = "absent" // yama bu cihaza uygulanmaz (ör. yazılım kurulu değil)
	missing = "missing"
	present = "installed"
)

// detect, yamanın durumunu kurulu yazılım ve güncellemelere bakarak belirler.
func detect(d Detection, sw []Software, kbs map[string]bool, osVersion string) string {
	switch d.Type {
	case "kb":
		if kbs[strings.ToUpper(d.Name)] {
			return present
		}
		return missing
	case "macos":
		if platform.CompareVersions(osVersion, d.FixedVersion) >= 0 {
			return present
		}
		return missing
	}
	for _, x := range sw {
		cmp := platform.CompareVersions
		switch d.Type {
		case "dpkg":
			if x.Source != "dpkg" || x.Name != d.Name {
				continue
			}
			cmp = platform.CompareDebian
		case "rpm":
			if x.Source != "rpm" || x.Name != d.Name {
				continue
			}
			cmp = platform.CompareDebian // epoch:version-release sıralaması bu kapsamda aynıdır
		default:
			if !strings.HasPrefix(strings.ToLower(x.Name), strings.ToLower(d.Name)) {
				continue
			}
		}
		if cmp(x.Version, d.FixedVersion) >= 0 {
			return present
		}
		return missing
	}
	return absent
}
