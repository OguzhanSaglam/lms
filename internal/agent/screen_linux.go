package agent

import (
	"errors"
	"image"
	"os"

	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
	"github.com/jezek/xgb/xtest"
	"github.com/kbinani/screenshot"
)

type screen struct {
	x    *xgb.Conn
	root xproto.Window
	keys map[xproto.Keysym]xproto.Keycode
	sh   map[xproto.Keysym]bool
}

func newScreen() (*screen, error) {
	if os.Getenv("DISPLAY") == "" {
		return nil, errors.New("X11 oturumu yok (Wayland'da XWayland ya da portal gerekir)")
	}
	x, err := xgb.NewConn()
	if err != nil {
		return nil, err
	}
	s := &screen{x: x, root: xproto.Setup(x).DefaultScreen(x).Root, keys: map[xproto.Keysym]xproto.Keycode{}, sh: map[xproto.Keysym]bool{}}
	if xtest.Init(x) == nil {
		st := xproto.Setup(x)
		if m, err := xproto.GetKeyboardMapping(x, st.MinKeycode, byte(st.MaxKeycode-st.MinKeycode+1)).Reply(); err == nil {
			n := int(m.KeysymsPerKeycode)
			for i := 0; i < len(m.Keysyms)/n; i++ {
				for j := 0; j < min(n, 2); j++ {
					k := m.Keysyms[i*n+j]
					if _, ok := s.keys[k]; !ok && k != 0 {
						s.keys[k], s.sh[k] = st.MinKeycode+xproto.Keycode(i), j == 1
					}
				}
			}
		}
	}
	return s, nil
}

func (s *screen) capture() (*image.RGBA, error) { return screenshot.CaptureDisplay(0) }

var special = map[string]xproto.Keysym{"Enter": 0xff0d, "Backspace": 0xff08, "Tab": 0xff09, "Escape": 0xff1b, "Delete": 0xffff, "ArrowLeft": 0xff51, "ArrowUp": 0xff52, "ArrowRight": 0xff53, "ArrowDown": 0xff54, "Home": 0xff50, "End": 0xff57, "PageUp": 0xff55, "PageDown": 0xff56}

func (s *screen) input(e inputEvent) {
	b := screenshot.GetDisplayBounds(0)
	switch e.Type {
	case "mouse":
		x, y := int16(float64(b.Dx())*clamp(e.X)), int16(float64(b.Dy())*clamp(e.Y))
		xtest.FakeInput(s.x, xproto.MotionNotify, 0, 0, s.root, x, y, 0)
		btn := map[int]byte{0: 1, 1: 2, 2: 3}[e.Button]
		if e.Action == "down" {
			xtest.FakeInput(s.x, xproto.ButtonPress, btn, 0, s.root, 0, 0, 0)
		} else if e.Action == "up" {
			xtest.FakeInput(s.x, xproto.ButtonRelease, btn, 0, s.root, 0, 0, 0)
		}
	case "key":
		k, ok := special[e.Key]
		if r := []rune(e.Key); !ok && len(r) == 1 {
			if k = xproto.Keysym(r[0]); r[0] > 0xff {
				k = 0x01000000 + xproto.Keysym(r[0])
			}
		}
		code, ok := s.keys[k]
		if !ok {
			return
		}
		shift := s.keys[0xffe1]
		if s.sh[k] {
			xtest.FakeInput(s.x, xproto.KeyPress, byte(shift), 0, s.root, 0, 0, 0)
		}
		xtest.FakeInput(s.x, xproto.KeyPress, byte(code), 0, s.root, 0, 0, 0)
		xtest.FakeInput(s.x, xproto.KeyRelease, byte(code), 0, s.root, 0, 0, 0)
		if s.sh[k] {
			xtest.FakeInput(s.x, xproto.KeyRelease, byte(shift), 0, s.root, 0, 0, 0)
		}
	}
	s.x.Sync()
}
