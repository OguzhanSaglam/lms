package platform

import (
	"math/rand/v2"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Listede olmayan konu Kafka'da açılmaz ve o servisin bütün olay çıkışını kilitler.
func TestEveryTopicIsCreated(t *testing.T) {
	b, err := os.ReadFile("bus.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\tTopic\w+\s+= "([^"]+)"`).FindAllStringSubmatch(string(b), -1)
	if len(m) < 30 {
		t.Fatal("konu sabitleri bulunamadı")
	}
	for _, x := range m {
		if !slices.Contains(AllTopics, x[1]) {
			t.Errorf("%s AllTopics listesinde yok", x[1])
		}
	}
}

// AWS'nin yayımladığı SigV4 ön imzalı adres örneği.
func TestSigV4OfficialVector(t *testing.T) {
	s := &S3{Region: "us-east-1", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	canonical := "GET\n/test.txt\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD"
	if _, sig := s.sign(at, canonical); sig != "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404" {
		t.Fatal(sig)
	}
}

// Sürüm karşılaştırması dpkg'nin kendisiyle rastgele sürümler üzerinde sınanır.
func TestCompareDebianMatchesDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg yok")
	}
	r := rand.New(rand.NewPCG(7, 7))
	gen := func() string {
		parts := []string{"1", "2", "10", "09", "0", "~rc1", "+b1", ".1", ".10", "a", "~", ".2", "ubuntu3"}
		v := string(rune('0' + r.IntN(4)))
		for range r.IntN(4) {
			v += parts[r.IntN(len(parts))]
		}
		if r.IntN(3) == 0 {
			v += "-" + parts[r.IntN(5)] + parts[r.IntN(len(parts))]
		}
		if r.IntN(6) == 0 {
			v = "1:" + v
		}
		return v
	}
	for range 400 {
		a, b := gen(), gen()
		want := 0
		if exec.Command("dpkg", "--compare-versions", a, "lt", b).Run() == nil {
			want = -1
		} else if exec.Command("dpkg", "--compare-versions", a, "gt", b).Run() == nil {
			want = 1
		}
		got := CompareDebian(a, b)
		if got < 0 {
			got = -1
		} else if got > 0 {
			got = 1
		}
		if got != want {
			t.Errorf("%q ile %q: %d, dpkg %d", a, b, got, want)
		}
	}
	if CompareVersions("10.2", "9.8") <= 0 || CompareVersions("131.0.6778.86", "131.0.6778.9") <= 0 {
		t.Fatal("sayısal parça karşılaştırması")
	}
}

func TestWindow(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.Parse("2006-01-02 15:04", s); return x }
	fri := Window{Start: "20:00", End: "06:00", Days: []int{5}} // cuma gecesi
	for s, want := range map[string]bool{"2026-12-25 20:00": true, "2026-12-26 05:59": true, "2026-12-26 06:00": false, "2026-12-25 05:00": false, "2026-12-26 21:00": false, "2026-12-25 19:59": false} {
		if fri.Contains(at(s)) != want {
			t.Error(s, "beklenen", want)
		}
	}
	if !(Window{}).Contains(at("2026-12-25 12:00")) {
		t.Error("boş pencere her zaman açık olmalı")
	}
	if (Window{Start: "20:00"}).Validate() == nil || (Window{Start: "25:00", End: "06:00"}).Validate() == nil || (Window{Days: []int{7}}).Validate() == nil {
		t.Error("geçersiz pencere kabul edildi")
	}
}

func TestSealer(t *testing.T) {
	k, _ := DeriveKey(strings.Repeat("a", 32), "x")
	k2, _ := DeriveKey(strings.Repeat("a", 32), "y")
	s, _ := NewSealer(k)
	o, _ := NewSealer(k2)
	b := s.Seal([]byte("gizli"), "kayıt-1")
	if p, err := s.Open(b, "kayıt-1"); err != nil || string(p) != "gizli" {
		t.Fatal(err)
	}
	if _, err := s.Open(b, "kayıt-2"); err == nil {
		t.Error("başka kayda taşınan şifreli veri açıldı")
	}
	if _, err := o.Open(b, "kayıt-1"); err == nil {
		t.Error("amaç anahtarları ayrışmıyor")
	}
	b[len(b)-1] ^= 1
	if _, err := s.Open(b, "kayıt-1"); err == nil {
		t.Error("bozulmuş veri açıldı")
	}
	if _, err := DeriveKey("kisa", "x"); err == nil {
		t.Error("kısa anahtar kabul edildi")
	}
}

func TestEnglish(t *testing.T) {
	verb := regexp.MustCompile(`%[-.0-9]*[a-z]|\{\{\w+\}\}`)
	for tr, en := range english {
		if a, b := verb.FindAllString(tr, -1), verb.FindAllString(en, -1); !slices.Equal(a, b) {
			t.Errorf("biçim alanları farklı: %q → %q", tr, en)
		}
	}
	for tr, en := range map[string]string{
		"Cihaz bulunamadı":                   "Device not found",
		"password: en az 12 karakter olmalı": "password: must have at least 12 characters",
		"Gerekli yetki: patch.deploy":        "Permission needed: patch.deploy",
		"sözlükte olmayan":                   "sözlükte olmayan",
	} {
		if got := detailEN(tr); got != en {
			t.Errorf("%q → %q, beklenen %q", tr, got, en)
		}
	}
}
