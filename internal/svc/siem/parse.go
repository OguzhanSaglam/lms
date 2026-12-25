package siem

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Raw, log.raw konusundaki ham kayıttır.
type Raw struct {
	ID         string         `json:"id"`
	Source     string         `json:"source"`
	Type       string         `json:"type"` // syslog | json | text
	ReceivedAt time.Time      `json:"received_at"`
	PeerIP     string         `json:"peer_ip,omitempty"`
	Raw        string         `json:"raw,omitempty"`
	Fields     map[string]any `json:"fields,omitempty"`
}

// Doc, ortak şemadaki (ECS adlandırması) normalize kayıttır.
type Doc map[string]any

func (d Doc) str(k string) string {
	switch v := d[k].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func (d Doc) set(k, v string) {
	if v != "" {
		d[k] = v
	}
}

func (d Doc) time() time.Time {
	if t, err := time.Parse(time.RFC3339Nano, d.str("@timestamp")); err == nil {
		return t
	}
	return time.Now()
}

type profile struct {
	re     *regexp.Regexp
	fields map[string]string
}

var (
	rfc5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\]) ?(?s)(.*)$`)
	rfc3164 = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) (?s)(.*)$`)
	tagRe   = regexp.MustCompile(`^([\w./-]+)(?:\[(\d+)\])?: `)
	sshRe   = regexp.MustCompile(`(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+`)
	cefRe   = regexp.MustCompile(`CEF:\d\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$`)
	kvPair  = regexp.MustCompile(`(\w+)=("[^"]*"|\S+)`)
)

// Windows güvenlik günlüğü olaylarının ortak şemadaki karşılığı.
var winEvents = map[string][3]string{
	"4624": {"login", "success", "authentication"}, "4625": {"login", "failure", "authentication"}, "4648": {"login", "success", "authentication"}, "4740": {"account-locked", "failure", "iam"},
	"4720": {"user-create", "success", "iam"}, "4726": {"user-delete", "success", "iam"}, "4728": {"group-add", "success", "iam"}, "4732": {"group-add", "success", "iam"}, "4756": {"group-add", "success", "iam"},
	"1102": {"log-clear", "success", "configuration"}, "4688": {"process-start", "success", "process"}, "7045": {"service-install", "success", "configuration"},
}

// Normalize, ham kaydı ortak şemaya çevirir. Tanınmayan biçim de kaybolmaz; metni message alanında kalır.
func Normalize(r Raw, extra []profile) Doc {
	d := Doc{"event.id": r.ID, "log.source": r.Source, "@timestamp": r.ReceivedAt.UTC().Format(time.RFC3339Nano)}
	if _, err := netip.ParseAddr(r.PeerIP); err == nil {
		d["observer.ip"] = r.PeerIP
	}
	msg := r.Raw
	if r.Fields != nil {
		for k, v := range r.Fields {
			switch v.(type) {
			case map[string]any, []any:
				b, _ := json.Marshal(v)
				d[k] = string(b)
			default:
				d[k] = v
			}
		}
		windows(d, r.Fields)
		msg = d.str("message")
	} else if strings.HasPrefix(strings.TrimSpace(msg), "{") {
		var f map[string]any
		if json.Unmarshal([]byte(msg), &f) == nil {
			r.Fields, r.Raw = f, ""
			return Normalize(r, extra)
		}
	}
	if m := rfc5424.FindStringSubmatch(msg); m != nil {
		if t, err := time.Parse(time.RFC3339Nano, m[2]); err == nil {
			d["@timestamp"] = t.UTC().Format(time.RFC3339Nano)
		}
		d.set("host.name", dash(m[3]))
		d.set("process.name", dash(m[4]))
		severity(d, m[1])
		msg = m[7]
	} else if m := rfc3164.FindStringSubmatch(msg); m != nil { // yıl ve saat dilimi içermez: alınma anı esas alınır
		d.set("host.name", m[3])
		severity(d, m[1])
		msg = m[4]
		if t := tagRe.FindStringSubmatch(msg); t != nil {
			d.set("process.name", t[1])
			msg = msg[len(t[0]):]
		}
	}
	if m := cefRe.FindStringSubmatch(msg); m != nil {
		d.set("observer.vendor", m[1])
		d.set("observer.product", m[2])
		d.set("event.code", m[4])
		cef(d, m[7])
		msg = m[5]
	} else if m := sshRe.FindStringSubmatch(msg); m != nil {
		d["event.action"], d["event.category"], d["user.name"], d["source.ip"] = "login", "authentication", m[2], m[3]
		d["event.outcome"] = map[string]string{"Failed": "failure", "Accepted": "success"}[m[1]]
	} else {
		matched := false
		for _, x := range extra {
			if m := x.re.FindStringSubmatch(msg); m != nil {
				for i, n := range x.re.SubexpNames() {
					if n != "" {
						d.set(strings.ReplaceAll(n, "_", "."), m[i])
					}
				}
				for k, v := range x.fields {
					d.set(k, v)
				}
				matched = true
				break
			}
		}
		if !matched && r.Fields == nil {
			for _, m := range kvPair.FindAllStringSubmatch(msg, 40) {
				if k := kvNames[strings.ToLower(m[1])]; k != "" && d[k] == nil {
					d.set(k, strings.Trim(m[2], `"`))
				}
			}
		}
	}
	d.set("message", strings.ToValidUTF8(msg, ""))
	for _, k := range []string{"source.ip", "destination.ip"} { // indeksleme hatasına yol açacak adres biçimi ayrı alana alınır
		if v := d.str(k); v != "" {
			if a, err := netip.ParseAddr(v); err == nil {
				d[k] = a.Unmap().String()
			} else {
				d[strings.TrimSuffix(k, ".ip")+".address"] = v
				delete(d, k)
			}
		}
	}
	return d
}

var kvNames = map[string]string{"srcip": "source.ip", "src": "source.ip", "src_ip": "source.ip", "dstip": "destination.ip", "dst": "destination.ip", "user": "user.name", "username": "user.name", "action": "event.action", "devname": "host.name", "host": "host.name"}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func severity(d Doc, pri string) {
	var n int
	_, _ = fmt.Sscan(pri, &n)
	d["log.syslog.severity"] = n & 7
}

func cef(d Doc, ext string) {
	// "a=b c=d e f=g" biçimi: değer, bir sonraki "anahtar=" ifadesine kadar sürer.
	idx := regexp.MustCompile(`(?:^|\s)(\w+)=`).FindAllStringSubmatchIndex(ext, -1)
	names := map[string]string{"src": "source.ip", "dst": "destination.ip", "suser": "user.name", "duser": "user.target.name", "act": "event.action", "outcome": "event.outcome", "shost": "host.name", "dhost": "destination.domain", "fname": "file.name", "msg": "event.reason"}
	for i, m := range idx {
		end := len(ext)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		if k := names[ext[m[2]:m[3]]]; k != "" {
			d.set(k, strings.ReplaceAll(strings.TrimSpace(ext[m[1]:end]), `\=`, "="))
		}
	}
}

func windows(d Doc, f map[string]any) {
	id := ""
	for _, k := range []string{"EventID", "event_id", "winlog.event_id"} {
		if v, ok := f[k]; ok {
			id = fmt.Sprint(v)
		}
	}
	e, ok := winEvents[id]
	if !ok {
		return
	}
	d["event.code"] = id
	d["event.action"], d["event.outcome"], d["event.category"] = e[0], e[1], e[2]
	pick := func(dst string, ks ...string) {
		for _, k := range ks {
			if v, ok := f[k].(string); ok && v != "" && v != "-" {
				d.set(dst, v)
				return
			}
		}
	}
	pick("user.name", "TargetUserName", "SubjectUserName")
	pick("source.ip", "IpAddress")
	pick("host.name", "Computer", "Hostname")
	if e[0] == "group-add" {
		pick("user.name", "SubjectUserName")
		pick("user.target.name", "MemberName", "MemberSid")
		pick("group.name", "TargetUserName")
	}
	if d.str("message") == "" {
		d["message"] = fmt.Sprintf("Windows %s: %s %s", id, e[0], d.str("user.name"))
	}
}

// decodeRaw, hem doğrudan toplayıcı kaydını hem de servis olay zarfını okur.
func decodeRaw(b []byte) (Raw, error) {
	var x struct {
		Raw
		EventType string          `json:"type"`
		Data      json.RawMessage `json:"data"`
		Occurred  time.Time       `json:"occurred_at"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return Raw{}, err
	}
	r := x.Raw
	r.Type = x.EventType
	if len(x.Data) > 0 {
		id := r.ID
		r = Raw{}
		if err := json.Unmarshal(x.Data, &r); err != nil {
			return r, err
		}
		if r.ID = id; r.ReceivedAt.IsZero() {
			r.ReceivedAt = x.Occurred
		}
	}
	if r.ID == "" {
		return r, fmt.Errorf("kayıt kimliği yok")
	}
	if r.ReceivedAt.IsZero() {
		r.ReceivedAt = time.Now()
	}
	return r, nil
}
