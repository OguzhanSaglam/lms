package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image/jpeg"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/coder/websocket"
)

// remote, uzak destek oturumudur. Kullanıcı onaylamadan ne ekran gönderilir ne girdi uygulanır.
func (a *Agent) remote(ctx context.Context, raw json.RawMessage) {
	r, err := dec[struct {
		ID       string `json:"session_id"`
		Admin    string `json:"admin"`
		Email    string `json:"admin_email"`
		Reason   string `json:"reason"`
		Consent  bool   `json:"consent"`
		Recorded bool   `json:"recorded"`
	}](raw)
	if err != nil {
		return
	}
	if _, dup := a.sessions.LoadOrStore(r.ID, true); dup {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Hour)
	defer cancel()
	cl := a.client()
	c, _, err := websocket.Dial(ctx, "wss"+cl.Base[len("https"):]+"/remote/"+r.ID, &websocket.DialOptions{HTTPClient: &http.Client{Transport: cl.HTTP.Transport}})
	if err != nil {
		a.Log.Error("uzak oturuma bağlanılamadı", "err", err)
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(256 << 10)
	ok, user := true, ""
	if r.Consent {
		who := r.Admin
		if who == "" {
			who = r.Email
		}
		cctx, stop := context.WithTimeout(ctx, 2*time.Minute)
		ok, user = a.OS.Consent(cctx, who, r.Reason, r.Recorded)
		stop()
	}
	send := func(v any) error {
		b, _ := json.Marshal(v)
		w, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		return c.Write(w, websocket.MessageText, b)
	}
	if send(map[string]any{"type": "consent", "granted": ok, "user": user}) != nil || !ok {
		time.Sleep(500 * time.Millisecond)
		return
	}
	a.Log.Info("uzak oturum başladı", "session", r.ID, "admin", r.Email, "approved_by", user)
	defer a.Log.Info("uzak oturum bitti", "session", r.ID)
	cmd, err := a.OS.CaptureCommand(ctx)
	if err != nil {
		_ = send(map[string]any{"type": "chat", "text": "Ekran paylaşılamıyor: " + err.Error()})
		return
	}
	in, e1 := cmd.StdinPipe()
	out, e2 := cmd.StdoutPipe()
	if e1 != nil || e2 != nil || cmd.Start() != nil {
		_ = send(map[string]any{"type": "chat", "text": "Ekran yakalama başlatılamadı"})
		return
	}
	defer func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	go func() { // sunucudan gelen girdi ve mesajlar
		defer cancel()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			m, err := dec[map[string]any](b)
			if err != nil {
				continue
			}
			switch m["type"] {
			case "mouse", "key":
				_, _ = in.Write(append(b, '\n'))
			case "chat":
				if t, ok := m["text"].(string); ok {
					a.OS.NotifyUser("BT destek", t)
				}
			case "state":
				if m["state"] == "ended" || m["state"] == "denied" {
					return
				}
			}
		}
	}()
	br := bufio.NewReaderSize(out, 1<<20)
	for ctx.Err() == nil {
		var n uint32
		if binary.Read(br, binary.BigEndian, &n) != nil || n > 4<<20 {
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		w, stop := context.WithTimeout(ctx, 10*time.Second)
		err := c.Write(w, websocket.MessageBinary, b)
		stop()
		if err != nil {
			return
		}
	}
}

// CaptureHelper, kullanıcı oturumunda çalışan yardımcı sürecin gövdesidir: stdout'a [uzunluk][JPEG] yazar,
// stdin'den girdi olaylarını okur. Değişmeyen kare gönderilmez.
func CaptureHelper(ctx context.Context, r io.Reader, w io.Writer) error {
	scr, err := newScreen()
	if err != nil {
		return err
	}
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if m, err := dec[inputEvent](sc.Bytes()); err == nil {
				scr.input(m)
			}
		}
		os.Exit(0) // agent kapandıysa ekran yakalama da durur
	}()
	bw := bufio.NewWriter(w)
	var prev []byte
	for ctx.Err() == nil {
		t := time.Now()
		img, err := scr.capture()
		if err != nil {
			return err
		}
		if prev == nil || !bytes.Equal(prev, img.Pix) {
			prev = append(prev[:0], img.Pix...)
			var b bytes.Buffer
			if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 55}); err != nil {
				return err
			}
			if err := binary.Write(bw, binary.BigEndian, uint32(b.Len())); err != nil {
				return err
			}
			if _, err := bw.Write(b.Bytes()); err != nil {
				return err
			}
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		time.Sleep(max(10*time.Millisecond, 150*time.Millisecond-time.Since(t)))
	}
	return ctx.Err()
}

type inputEvent struct {
	Type   string  `json:"type"`
	Action string  `json:"action"`
	Button int     `json:"button"`
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Key    string  `json:"key"`
}
