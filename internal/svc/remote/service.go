// Package remote: ekran paylaşımı relay'i, kullanıcı onayı ve oturum kaydı.
// Yönetici ve agent farklı replica'lara bağlanabilir; iki uç Redis kanalları üzerinden buluşur.
package remote

import (
	"bufio"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "remote", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	s3   *p.S3
	seal *p.Sealer
}

const sesSQL = "SELECT x.*, d.hostname, d.site_id, d.group_ids FROM remote_sessions x JOIN device_refs d ON d.device_id=x.device_id WHERE true"

const maxFrame = 4 << 20

func initService(ctx context.Context, a *p.App) error {
	if err := a.Cfg.Need("REDIS_URL"); err != nil {
		return err
	}
	s := &svc{App: a}
	var err error
	if s.s3, err = a.S3(); err != nil {
		return err
	}
	if err := s.s3.EnsureBucket(ctx); err != nil {
		return err
	}
	if s.seal, err = a.Sealer("recording"); err != nil {
		return err
	}
	a.TrackDevices(nil)
	a.Read("GET /api/v1/remote/sessions", "", func(c *p.Ctx) (any, error) {
		// Oturumu başlatabilen ya da kaydını izleyebilen (güvenlik, denetçi) listeyi görür.
		if c.Perm = "remote.session.start"; !c.P.Can(c.Perm) {
			if c.Perm = "remote.recording.read"; !c.P.Can(c.Perm) {
				return nil, p.Forbidden("Uzak oturumları görme yetkiniz yok")
			}
		}
		return c.Query(sesSQL).Eq("state", "x.state").Eq("device_id", "x.device_id").Scope("d.site_id", "d.group_ids").Page()
	})
	a.Read("GET /api/v1/remote/sessions/{id}", "remote.session.start", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var dev string
		if err := c.DB().QueryRow(c, "SELECT device_id FROM remote_sessions WHERE id=$1", id).Scan(&dev); err != nil {
			return nil, err
		}
		if _, err := c.Device(dev); err != nil {
			return nil, err
		}
		return c.One(sesSQL+" AND x.id=$1", id)
	})
	a.Write("POST /api/v1/remote/sessions", "remote.session.start", "remote.session.start", func(c *p.Ctx) (any, error) {
		var in struct {
			Device     string `json:"device_id"`
			Reason     string `json:"reason"`
			Unattended bool   `json:"unattended"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("device", in.Device, in)
		d, err := c.Device(in.Device)
		if err != nil {
			return nil, err
		}
		if d.Status != "active" {
			return nil, p.Conflict("Cihaz çevrimiçi değil")
		}
		if in.Unattended && !c.P.Allows("remote.session.unattended", d.SiteID, d.GroupIDs) {
			return nil, p.Forbidden("Kullanıcı onayı olmadan bağlanma yetkiniz yok")
		}
		var dec struct {
			Max     int  `json:"max_minutes"`
			Record  bool `json:"record"`
			Consent bool `json:"consent"`
		}
		// PAM politikası alınamazsa oturum başlamaz.
		if err := a.Call(c, "pam", "POST", "/internal/v1/remote-decision", map[string]any{"admin_id": c.P.ID, "device_id": d.DeviceID, "unattended": in.Unattended}, &dec); err != nil {
			return nil, err
		}
		id := p.NewID()
		if _, err := c.Exec("INSERT INTO remote_sessions(id,device_id,admin_id,admin_email,admin_name,reason,consent_required,max_minutes,recorded) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", id, d.DeviceID, c.P.ID, c.P.Email, c.P.Name, in.Reason, dec.Consent, dec.Max, dec.Record); err != nil {
			return nil, err
		}
		if err := request(c, c.DB(), d.DeviceID, map[string]any{"session_id": id, "admin": c.P.Name, "admin_email": c.P.Email, "reason": in.Reason, "consent": dec.Consent, "recorded": dec.Record}); err != nil {
			return nil, err
		}
		c.Status(201)
		return c.One(sesSQL+" AND x.id=$1", id)
	})
	a.Write("DELETE /api/v1/remote/sessions/{id}", "remote.session.start", "remote.session.end", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("remote_session", id, nil)
		var dev string
		if err := c.DB().QueryRow(c, "SELECT device_id FROM remote_sessions WHERE id=$1", id).Scan(&dev); err != nil {
			return nil, err
		}
		if _, err := c.Device(dev); err != nil {
			return nil, err
		}
		if err := s.finish(c, c.DB(), id, "ended", s.Cfg.Tr("Yönetici bitirdi")); err != nil {
			return nil, err
		}
		c.After(func() { s.control(context.WithoutCancel(c), id, "ended", "") })
		return map[string]bool{"ok": true}, nil
	})
	a.Write("GET /api/v1/remote/sessions/{id}/recording", "remote.recording.read", "remote.recording.play", s.playback)
	a.Mux.HandleFunc("GET /api/v1/remote/sessions/{id}/ws", s.adminWS)
	a.Mux.HandleFunc("GET /internal/v1/relay/{id}", s.agentWS)
	// Cihazın bildirim kanalı o an kopuksa istek kaybolmasın: agent katılana kadar yinelenir (agent yinelenen isteği ayıklar).
	a.Every("renotify", s.Cfg.Dur("REMOTE_RENOTIFY", 5*time.Second), func(ctx context.Context) error {
		rows, err := p.IntoAll[map[string]any](ctx, a.DB, "SELECT device_id,id AS session_id,admin_name AS admin,admin_email,reason,consent_required AS consent,recorded FROM remote_sessions WHERE state='waiting_consent' AND agent_joined_at IS NULL AND created_at<now()-interval '3 seconds'")
		for _, r := range rows {
			dev, _ := r["device_id"].(string)
			delete(r, "device_id")
			if err == nil {
				err = a.Tx(ctx, func(tx pgx.Tx) error { return request(ctx, tx, dev, r) })
			}
		}
		return err
	})
	a.Every("timeouts", 10*time.Second, func(ctx context.Context) error {
		ids, err := p.IntoAll[struct{ ID, State string }](ctx, a.DB, "SELECT id,state FROM remote_sessions WHERE (state='waiting_consent' AND created_at<now()-interval '3 minutes') OR (state='active' AND started_at<now()-make_interval(mins=>max_minutes))")
		for _, x := range ids {
			if err == nil {
				st, why := "ended", s.Cfg.Tr("Süre doldu")
				if x.State == "waiting_consent" {
					st, why = "expired", s.Cfg.Tr("Kullanıcı yanıt vermedi")
				}
				if err = a.Tx(ctx, func(tx pgx.Tx) error { return s.finish(ctx, tx, x.ID, st, why) }); err == nil {
					s.control(ctx, x.ID, "ended", why)
				}
			}
		}
		return err
	})
	a.Every("retention", 6*time.Hour, func(ctx context.Context) error {
		rows, err := p.IntoAll[struct {
			ID  string `json:"id"`
			Key string `json:"recording_key"`
		}](ctx, a.DB, "SELECT id,recording_key FROM remote_sessions WHERE recording_key IS NOT NULL AND recording_expires_at<now()")
		for _, r := range rows {
			if err == nil {
				if err = s.s3.Delete(ctx, r.Key); err == nil {
					_, err = a.DB.Exec(ctx, "UPDATE remote_sessions SET recording_key=NULL WHERE id=$1", r.ID)
				}
			}
		}
		return err
	})
	return nil
}

func (s *svc) finish(ctx context.Context, q p.Querier, id, st, why string) error {
	b, err := p.IntoAll[map[string]any](ctx, q, "UPDATE remote_sessions SET state=$2, end_reason=$3, ended_at=now() WHERE id=$1 AND state IN ('waiting_consent','active') RETURNING id AS session_id, device_id, admin_id, admin_email, recorded, coalesce(extract(epoch FROM now()-started_at)::int,0) AS duration_sec, state", id, st, why)
	if err != nil || len(b) == 0 {
		return err
	}
	return p.Emit(ctx, q, p.TopicRemoteEnded, id, b[0])
}

func request(ctx context.Context, q p.Querier, device string, data map[string]any) error {
	return p.EmitNotify(ctx, q, p.Notify{DeviceIDs: []string{device}, Type: "remote_request", Data: data})
}

func ch(id, side string) string { return "remote:" + id + ":" + side }

// Kanal mesajının ilk baytı WebSocket çerçeve türüdür: 't' metin, 'b' ikili (ekran karesi).
func (s *svc) send(ctx context.Context, id, side string, typ websocket.MessageType, b []byte) error {
	k := byte('t')
	if typ == websocket.MessageBinary {
		k = 'b'
	}
	return s.Redis.Publish(ctx, ch(id, side), append([]byte{k}, b...)).Err()
}

func (s *svc) control(ctx context.Context, id, state, reason string) {
	b, _ := json.Marshal(map[string]string{"type": "state", "state": state, "reason": reason})
	for _, side := range []string{"admin", "agent"} {
		_ = s.send(ctx, id, side, websocket.MessageText, b)
	}
}

// bridge, bir ucun WebSocket'ini kendi kanalına bağlar. in, istemciden gelen her mesaj için çağrılır.
func (s *svc) bridge(ctx context.Context, c *websocket.Conn, id, side string, in func(websocket.MessageType, []byte) error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sub := s.Redis.Subscribe(ctx, ch(id, side))
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		return
	}
	go func() {
		defer cancel()
		ping := time.NewTicker(20 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ping.C:
				pc, stop := context.WithTimeout(ctx, 10*time.Second)
				err := c.Ping(pc)
				stop()
				if err != nil {
					return
				}
			case m, ok := <-sub.Channel():
				if !ok || len(m.Payload) < 2 {
					return
				}
				t := websocket.MessageText
				if m.Payload[0] == 'b' {
					t = websocket.MessageBinary
				}
				wc, stop := context.WithTimeout(ctx, 10*time.Second)
				err := c.Write(wc, t, []byte(m.Payload[1:]))
				stop()
				var st struct{ Type, State string }
				if err != nil {
					return
				}
				if t == websocket.MessageText && json.Unmarshal([]byte(m.Payload[1:]), &st) == nil && st.Type == "state" && (st.State == "ended" || st.State == "denied") {
					_ = c.Close(websocket.StatusNormalClosure, st.State)
					return
				}
			}
		}
	}()
	for {
		t, b, err := c.Read(ctx)
		if err != nil || in(t, b) != nil {
			return
		}
	}
}

func (s *svc) adminWS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10)
	actx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	_, b, err := c.Read(actx)
	cancel()
	var in struct{ Token string }
	if err != nil || json.Unmarshal(b, &in) != nil || !p.IsUUID(id) {
		return
	}
	pr, _, err := s.Auth.Verify(r.Context(), in.Token)
	var st string
	if err != nil || s.DB.QueryRow(r.Context(), "SELECT state FROM remote_sessions WHERE id=$1 AND admin_id=$2 AND state IN ('waiting_consent','active')", id, pr.ID).Scan(&st) != nil {
		_ = c.Close(websocket.StatusPolicyViolation, "yetki yok")
		return
	}
	hello, _ := json.Marshal(map[string]string{"type": "state", "state": st})
	if c.Write(r.Context(), websocket.MessageText, hello) != nil {
		return
	}
	s.bridge(r.Context(), c, id, "admin", func(t websocket.MessageType, b []byte) error {
		var m map[string]any
		if t != websocket.MessageText || json.Unmarshal(b, &m) != nil {
			return nil
		}
		switch m["type"] {
		case "mouse", "key":
		case "chat":
			m["from"] = "admin"
			b, _ = json.Marshal(m)
		default:
			return nil
		}
		// Onaydan önce hiçbir girdi cihaza iletilmez.
		var ok bool
		if err := s.DB.QueryRow(r.Context(), "SELECT state='active' FROM remote_sessions WHERE id=$1", id).Scan(&ok); err != nil || !ok {
			return nil
		}
		return s.send(r.Context(), id, "agent", websocket.MessageText, b)
	})
	// Yönetici sayfayı kapattıysa oturum açık kalmaz.
	ctx := context.WithoutCancel(r.Context())
	if err := s.Tx(ctx, func(tx pgx.Tx) error { return s.finish(ctx, tx, id, "ended", s.Cfg.Tr("Yönetici ayrıldı")) }); err == nil {
		s.control(ctx, id, "ended", s.Cfg.Tr("Yönetici ayrıldı"))
	}
}

func (s *svc) agentWS(w http.ResponseWriter, r *http.Request) {
	if _, err := s.InternalCaller(r); err != nil {
		s.Fail(w, r, err)
		return
	}
	id, dev := r.PathValue("id"), r.URL.Query().Get("device_id")
	var x struct {
		Consent bool   `json:"consent_required"`
		State   string `json:"state"`
		Record  bool   `json:"recorded"`
	}
	// Tek katılım hakkı vardır; ikinci bağlantı aynı oturuma giremez.
	if !p.IsUUID(id) || !p.IsUUID(dev) || p.Into(r.Context(), s.DB, &x, "UPDATE remote_sessions SET agent_joined_at=now() WHERE id=$1 AND device_id=$2 AND state='waiting_consent' AND agent_joined_at IS NULL RETURNING consent_required,state,recorded", id, dev) != nil {
		s.Fail(w, r, p.NotFound("Oturum"))
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(maxFrame)
	ctx := context.WithoutCancel(r.Context())
	active := false
	var rec *recorder
	s.bridge(r.Context(), c, id, "agent", func(t websocket.MessageType, b []byte) error {
		if t == websocket.MessageBinary {
			if !active {
				return nil // onaysız ekran verisi yok sayılır
			}
			if rec != nil {
				if err := rec.write(b); err != nil {
					s.Log.ErrorContext(ctx, "oturum kaydı yazılamadı", "session", id, "err", err)
					return err // kaydedilemeyen oturum sürdürülmez
				}
			}
			return s.send(ctx, id, "admin", t, b)
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil
		}
		switch m["type"] {
		case "consent":
			if active {
				return nil
			}
			if m["granted"] != true {
				err := s.Tx(ctx, func(tx pgx.Tx) error { return s.finish(ctx, tx, id, "denied", s.Cfg.Tr("Kullanıcı reddetti")) })
				s.control(ctx, id, "denied", s.Cfg.Tr("Kullanıcı bağlantıyı reddetti"))
				if err == nil {
					err = io.EOF
				}
				return err
			}
			user, _ := m["user"].(string)
			if !x.Consent {
				user = s.Cfg.Tr("PAM onayı")
			}
			n, err := s.DB.Exec(ctx, "UPDATE remote_sessions SET state='active', started_at=now(), approved_by=$2 WHERE id=$1 AND state='waiting_consent'", id, user)
			if err != nil || n.RowsAffected() == 0 {
				return io.EOF
			}
			if x.Record {
				if rec, err = newRecorder(s.seal, id); err != nil {
					return err
				}
			}
			active = true
			s.control(ctx, id, "active", "")
		case "chat":
			m["from"] = "user"
			b, _ = json.Marshal(m)
			return s.send(ctx, id, "admin", websocket.MessageText, b)
		}
		return nil
	})
	if err := s.Tx(ctx, func(tx pgx.Tx) error { return s.finish(ctx, tx, id, "ended", s.Cfg.Tr("Cihaz bağlantısı kapandı")) }); err == nil {
		s.control(ctx, id, "ended", s.Cfg.Tr("Cihaz bağlantısı kapandı"))
	}
	if rec != nil {
		if err := s.store(ctx, rec, id); err != nil {
			s.Log.ErrorContext(ctx, "oturum kaydı depoya yazılamadı", "session", id, "err", err)
			s.Metrics.Add("recording_errors_total", 1)
		}
	}
}

// ---- Kayıt: [uzunluk u32][mühürlü( zaman ms u32 | JPEG )]… ----

type recorder struct {
	f     *os.File
	w     *bufio.Writer
	seal  *p.Sealer
	id    string
	start time.Time
	n     int
}

func newRecorder(seal *p.Sealer, id string) (*recorder, error) {
	f, err := os.CreateTemp("", "rec-*")
	if err != nil {
		return nil, err
	}
	return &recorder{f: f, w: bufio.NewWriter(f), seal: seal, id: id, start: time.Now()}, nil
}

func (r *recorder) write(frame []byte) error {
	b := binary.BigEndian.AppendUint32(nil, uint32(time.Since(r.start).Milliseconds()))
	enc := r.seal.Seal(append(b, frame...), r.id+"|"+itoa(r.n)) // sıra numarası ek veri: kare çıkarma/yer değiştirme fark edilir
	r.n++
	if err := binary.Write(r.w, binary.BigEndian, uint32(len(enc))); err != nil {
		return err
	}
	_, err := r.w.Write(enc)
	return err
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (s *svc) store(ctx context.Context, r *recorder, id string) error {
	defer os.Remove(r.f.Name())
	defer r.f.Close()
	if err := r.w.Flush(); err != nil {
		return err
	}
	size, err := r.f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err := r.f.Seek(0, 0); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, r.f); err != nil {
		return err
	}
	if _, err := r.f.Seek(0, 0); err != nil {
		return err
	}
	key := "recordings/" + time.Now().UTC().Format("2006/01/") + id + ".rec"
	if err := s.s3.Put(ctx, key, r.f, size, hex.EncodeToString(h.Sum(nil))); err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, "UPDATE remote_sessions SET recording_key=$2, frame_count=$3, recording_expires_at=now()+interval '90 days' WHERE id=$1", id, key, r.n)
	return err
}

// playback, kaydı çözerek [zaman ms u32][uzunluk u32][JPEG]… akışı olarak verir. İzleme denetime yazılır.
func (s *svc) playback(c *p.Ctx) (any, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	c.Target("remote_session", id, nil)
	var dev string
	var key *string
	if err := c.DB().QueryRow(c, "SELECT device_id,recording_key FROM remote_sessions WHERE id=$1", id).Scan(&dev, &key); err != nil {
		return nil, err
	}
	if _, err := c.Device(dev); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, p.NotFound("Oturum kaydı")
	}
	body, _, err := s.s3.Get(c, *key)
	if err != nil {
		return nil, err
	}
	w := c.Raw()
	c.After(func() {
		defer body.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		r := bufio.NewReader(body)
		for i := 0; ; i++ {
			var n uint32
			if binary.Read(r, binary.BigEndian, &n) != nil || n > maxFrame*2 {
				return
			}
			enc := make([]byte, n)
			if _, err := io.ReadFull(r, enc); err != nil {
				return
			}
			b, err := s.seal.Open(enc, id+"|"+itoa(i))
			if err != nil || len(b) < 4 {
				s.Log.ErrorContext(c, "oturum kaydı bozuk", "session", id, "frame", i)
				return
			}
			out := append(append([]byte{}, b[:4]...), binary.BigEndian.AppendUint32(nil, uint32(len(b)-4))...)
			if _, err := w.Write(append(out, b[4:]...)); err != nil {
				return
			}
		}
	})
	return map[string]bool{"ok": true}, nil
}
