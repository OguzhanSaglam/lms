package e2e

import (
	"context"
	"testing"
)

// P3/P4 + Faz 0 kabul kriteri: cihaz kodla kaydolur, mTLS ile yenilenir, envanterini iletir.
func TestEnrollRefreshInventory(t *testing.T) {
	s := site(t, "Ankara")
	d := enroll(t, s, "windows")
	r := d.refresh(t, nil)
	if n := r["next_poll_after_sec"].(float64); n < 90*60*0.8 || n > 90*60*1.2 {
		t.Fatalf("jitter sınır dışında: %v", n)
	}
	inv := obj{"captured_at": "2026-12-25T10:00:00Z", "hardware": obj{"cpu_model": "Test", "memory_bytes": 16e9}, "os": obj{"version": "11 24H2"}, "software": []obj{{"name": "7-Zip", "version": "24.08", "publisher": "Igor Pavlov"}}, "users": []obj{{"username": "elif", "is_primary": true}}}
	for i := 0; i < 2; i++ { // idempotent: aynı snapshot iki kez gelirse tek kayıt
		if c, r := d.do("POST", "/inventory", inv); c != 202 {
			t.Fatal(c, r)
		}
	}
	eventually(t, "envanter", func() bool { return admin.ok(t, "GET", "/devices/"+d.id, nil)["primary_user"] == "elif" })
	if sw := admin.list(t, "/devices/"+d.id+"/software"); len(sw) != 1 || sw[0]["version"] != "24.08" {
		t.Fatal(sw)
	}
	var n int
	if err := st.Apps["endpoint-core"].DB.QueryRow(context.Background(), "SELECT count(*) FROM inventory_snapshots WHERE device_id=$1", d.id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("snapshot sayısı %d %v", n, err)
	}
}
