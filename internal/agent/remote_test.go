package agent

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type stillScreen struct {
	Platform
	stopped chan struct{}
}

func (stillScreen) Consent(context.Context, string, string, bool) (bool, string) { return true, "ada" }

// Capture, tek kare gönderip susan bir ekranı taklit eder: masaüstünde hiçbir şey değişmiyor.
func (s stillScreen) Capture(context.Context) (*capture, error) {
	out, w := io.Pipe()
	er, ew := io.Pipe()
	go func() { _ = binary.Write(w, binary.BigEndian, uint32(3)); _, _ = w.Write([]byte("jpg")) }()
	return &capture{In: nopCloser{io.Discard}, Out: out, Err: er, Stop: func() { w.Close(); ew.Close(); close(s.stopped) }}, nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func TestCaptureStopsWithSession(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			typ, _, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary { // görüntü geldi; uzman oturumu bitiriyor
				_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"state","state":"ended"}`))
				_, _, _ = c.Read(r.Context())
				return
			}
		}
	}))
	defer srv.Close()
	os := stillScreen{stopped: make(chan struct{})}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), OS: os, cl: &Client{Base: strings.TrimSuffix(srv.URL, "/"), HTTP: srv.Client()}}
	done := make(chan struct{})
	go func() { a.remote(context.Background(), []byte(`{"session_id":"s1","consent":true}`)); close(done) }()
	for _, c := range []chan struct{}{os.stopped, done} {
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("oturum bitti ama ekran yakalama sürüyor")
		}
	}
}
