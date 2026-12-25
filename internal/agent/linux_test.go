//go:build linux

package agent

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Yalıtım kuralları gerçek nftables ile ayrı bir ağ ad alanında sınanır; test makinesinin ağı etkilenmez.
func TestIsolate(t *testing.T) {
	if os.Getenv("LMS_NETNS") == "" {
		if os.Getuid() != 0 || !has("nft") || !has("ip") {
			t.Skip("root gerekli")
		}
		self, _ := os.Executable()
		c := exec.Command("unshare", "-n", self, "-test.run", "TestIsolate", "-test.v")
		c.Env = append(os.Environ(), "LMS_NETNS=1")
		b, err := c.CombinedOutput()
		if err != nil {
			if strings.Contains(string(b), "unshare") {
				t.Skip("ağ ad alanı açılamıyor")
			}
			t.Fatalf("%s", b)
		}
		if strings.Contains(string(b), "SKIP") {
			t.Skipf("%s", b)
		}
		return
	}
	ip := func(a string) {
		if b, err := exec.Command("ip", strings.Fields(a)...).CombinedOutput(); err != nil {
			t.Skipf("unshare: %s %s", a, b)
		}
	}
	// Karşı uç: ayrı ad alanında gerçek dinleyiciler (yönetim sunucusu .5, başka makine .7).
	peer := exec.Command("unshare", "-n", "sh", "-c", `while ! ip link show d1 >/dev/null 2>&1; do sleep 0.05; done; ip link set lo up; ip addr add 10.9.0.5/24 dev d1; ip addr add 10.9.0.7/24 dev d1; ip link set d1 up
exec python3 -c 'import socket,time
L=[]
for a in [("10.9.0.5",443),("10.9.0.5",22),("10.9.0.7",80)]:
 s=socket.socket(); s.bind(a); s.listen(); L.append(s)
time.sleep(60)' `)
	if err := peer.Start(); err != nil {
		t.Skip("unshare")
	}
	defer func() { _ = peer.Process.Kill() }()
	time.Sleep(200 * time.Millisecond)
	ip("link set lo up")
	ip("link add d0 type veth peer name d1")
	ip("link set d1 netns " + strconv.Itoa(peer.Process.Pid))
	ip("addr add 10.9.0.1/24 dev d0")
	ip("link set d0 up")
	blocked := func(addr string) bool {
		c, err := net.DialTimeout("tcp", addr, 700*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err != nil
	}
	for i := 0; i < 20 && blocked("10.9.0.7:80"); i++ {
	}
	ctx := context.Background()
	l := linux{}
	if err := l.Isolate(ctx, true, nil); err == nil {
		t.Fatal("sunucu adresi bilinmeden yalıtım yapılmamalı")
	}
	if blocked("10.9.0.7:80") {
		t.Fatal("yalıtımdan önce engelli")
	}
	if err := l.Isolate(ctx, true, []string{"10.9.0.5:443"}); err != nil {
		t.Fatal(err)
	}
	if !blocked("10.9.0.7:80") || !blocked("10.9.0.5:22") {
		t.Fatal("yalıtılmış cihaz başka adrese ulaşabiliyor")
	}
	if blocked("10.9.0.5:443") {
		t.Fatal("yönetim sunucusuna erişim kesildi")
	}
	if err := l.Isolate(ctx, false, nil); err != nil || blocked("10.9.0.7:80") {
		t.Fatal("yalıtım kaldırılamadı", err)
	}
}

func TestSetPassword(t *testing.T) {
	if os.Getuid() != 0 || !has("useradd") {
		t.Skip("root gerekli")
	}
	const u = "lmstestadm"
	_ = exec.Command("userdel", u).Run()
	if b, err := exec.Command("useradd", "-M", u).CombinedOutput(); err != nil {
		t.Skipf("%s", b)
	}
	defer exec.Command("userdel", u).Run()
	before := outSafe("getent", "shadow", u)
	pw, _ := randomPassword(24)
	if err := (linux{}).SetPassword(context.Background(), u, pw); err != nil {
		t.Fatal(err)
	}
	if after := outSafe("getent", "shadow", u); after == before || strings.Contains(after, pw) {
		t.Fatal("parola değişmedi")
	}
	if (linux{}).SetPassword(context.Background(), "root:x\nroot", pw) == nil {
		t.Fatal("satır enjeksiyonu kabul edildi")
	}
}

func TestFacts(t *testing.T) {
	l := linux{}
	hw, o, _ := l.Facts()
	if hw["memory_bytes"].(uint64) == 0 || o["version"] == "" {
		t.Fatal(hw, o)
	}
	ps, err := l.Processes()
	if err != nil || len(ps) == 0 {
		t.Fatal(err)
	}
	if l.CommandLine(os.Getpid()) == "" {
		t.Fatal("komut satırı boş")
	}
}
