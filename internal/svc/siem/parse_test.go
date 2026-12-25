package siem

import (
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for name, x := range map[string]struct {
		raw  string
		want map[string]string
	}{
		"rfc5424 ssh":   {`<38>1 2026-12-25T11:59:58Z web01 sshd 812 - - Failed password for invalid user root from 203.0.113.9 port 5122 ssh2`, map[string]string{"host.name": "web01", "process.name": "sshd", "user.name": "root", "source.ip": "203.0.113.9", "event.outcome": "failure", "event.action": "login", "@timestamp": "2026-12-25T11:59:58Z"}},
		"rfc3164":       {`<38>Dec 25 11:59:58 web01 sshd[812]: Accepted publickey for ali from 10.1.1.5 port 5122 ssh2`, map[string]string{"host.name": "web01", "user.name": "ali", "event.outcome": "success"}},
		"cef":           {`<134>1 2026-12-25T11:59:58Z fw - - - - CEF:0|Üretici|Duvar|1.0|100|Bağlantı engellendi|7|src=10.2.3.4 dst=8.8.8.8 suser=veli`, map[string]string{"observer.vendor": "Üretici", "source.ip": "10.2.3.4", "destination.ip": "8.8.8.8"}},
		"anahtar=değer": {`devname="fw1" srcip=10.0.0.1 dstip=1.1.1.1 action="deny"`, map[string]string{"host.name": "fw1", "source.ip": "10.0.0.1", "event.action": "deny"}},
		"json":          {`{"message":"x","source.ip":"::ffff:10.0.0.7"}`, map[string]string{"message": "x", "source.ip": "10.0.0.7"}},
		"bozuk IP":      {`{"message":"x","source.ip":"bilinmiyor"}`, map[string]string{"source.address": "bilinmiyor", "source.ip": ""}},
		"tanınmayan":    {`tamamen serbest metin`, map[string]string{"message": "tamamen serbest metin"}},
		"bozuk json":    {`{"message":`, map[string]string{"message": `{"message":`}},
	} {
		d := Normalize(Raw{ID: "1", Source: "t", ReceivedAt: now, PeerIP: "10.9.9.9", Raw: x.raw}, nil)
		for k, v := range x.want {
			if d.str(k) != v {
				t.Errorf("%s: %s = %q, beklenen %q", name, k, d.str(k), v)
			}
		}
	}
}

func FuzzNormalize(f *testing.F) {
	f.Add("<38>1 2026-12-25T11:59:58Z web01 sshd 812 - - x")
	f.Add("CEF:0|a|b|c|d|e|f|src=")
	f.Add(`{"a":{"b":[1]}}`)
	f.Fuzz(func(t *testing.T, s string) {
		if Normalize(Raw{ID: "1", Raw: s}, nil) == nil {
			t.Fatal("kayıt kayboldu")
		}
	})
}
