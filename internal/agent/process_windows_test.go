package agent

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Kötüye kullanılan araçların komut satırı, süreç kısa ömürlü olsa da eksiksiz okunmalı.
func TestCommandLine(t *testing.T) {
	long := strings.Repeat("ş", 6000)
	c := exec.Command("powershell.exe", "-NoProfile", "-Command", "Start-Sleep 30 #"+long)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	from := time.Now()
	got := win{}.CommandLine(c.Process.Pid)
	if !strings.Contains(got, "Start-Sleep 30 #"+long) {
		t.Fatalf("eksik komut satırı: %d karakter, %.80q", len(got), got)
	}
	if d := time.Since(from); d > time.Second {
		t.Errorf("çok yavaş: %v", d)
	}
}
