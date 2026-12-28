package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Gerçek bir harici birim (disk görüntüsü) takılır; engel açıkken çıkarılmalı.
func TestMacUSBBlock(t *testing.T) {
	if os.Getenv("LMS_NATIVE") == "" {
		t.Skip("LMS_NATIVE=1 değil")
	}
	img := filepath.Join(t.TempDir(), "u.dmg")
	if b, err := exec.Command("hdiutil", "create", "-size", "20m", "-fs", "HFS+", "-volname", "LMS USB", img).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	if b, err := exec.Command("hdiutil", "attach", img).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	defer exec.Command("hdiutil", "detach", "-force", "/Volumes/LMS USB").Run()
	if n, err := (mac{}).BlockUSB(context.Background(), true); err != nil || len(n) != 0 {
		t.Fatal("USB olmayan birim çıkarıldı", n, err)
	}
	macVolumes, macUSBProtocol = "", "Disk Image"
	defer func() { macUSBProtocol = "USB" }()
	n, err := (mac{}).BlockUSB(context.Background(), true)
	if err != nil || len(n) != 1 || !strings.Contains(n[0], "LMS USB") {
		t.Fatal(n, err)
	}
	if _, err := os.Stat("/Volumes/LMS USB"); err == nil {
		t.Fatal("birim hâlâ takılı")
	}
}
