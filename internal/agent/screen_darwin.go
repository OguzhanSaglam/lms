package agent

import (
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ebitengine/purego"
)

// CoreGraphics cgo'suz çağrılır; agent böylece Linux'ta da macOS için derlenebilir.
var cg struct {
	mainDisplay            func() uint32
	pixelsWide, pixelsHigh func(uint32) uintptr
	createImage            func(uint32) uintptr
	width, height, perRow  func(uintptr) uintptr
	provider               func(uintptr) uintptr
	copyData               func(uintptr) uintptr
	releaseImage           func(uintptr)
	screenOK, askScreen    func() bool
	inputOK, askInput      func() bool
	mouse                  func(src uintptr, typ uint32, x, y float64, button uint32) uintptr
	key                    func(src uintptr, code uint16, down bool) uintptr
	unicode                func(ev, n uintptr, s *uint16)
	post                   func(tap uint32, ev uintptr)
	setField               func(ev uintptr, field uint32, v int64)
	cfBytes, cfLen         func(uintptr) uintptr
	cfRelease              func(uintptr)
}

type screen struct {
	display uint32
	down    int // basılı fare düğmesi; -1: yok
	canType bool
	clicks  int64 // art arda tıklama sayısı: macOS çift tıklamayı kendisi saymaz, olaydan okur
	last    struct {
		at     time.Time
		x, y   float64
		button int
	}
}

func load(lib uintptr, m map[string]any) error {
	for n, f := range m {
		p, err := purego.Dlsym(lib, n)
		if err != nil {
			if n == "CGDisplayCreateImage" { // yeni sürümlerde kalkarsa screencapture kullanılır
				continue
			}
			return err
		}
		purego.RegisterFunc(f, p)
	}
	return nil
}

func newScreen() (*screen, error) {
	g, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, err
	}
	f, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(load(g, map[string]any{"CGMainDisplayID": &cg.mainDisplay, "CGDisplayPixelsWide": &cg.pixelsWide, "CGDisplayPixelsHigh": &cg.pixelsHigh, "CGDisplayCreateImage": &cg.createImage,
		"CGImageGetWidth": &cg.width, "CGImageGetHeight": &cg.height, "CGImageGetBytesPerRow": &cg.perRow, "CGImageGetDataProvider": &cg.provider, "CGDataProviderCopyData": &cg.copyData, "CGImageRelease": &cg.releaseImage,
		"CGPreflightScreenCaptureAccess": &cg.screenOK, "CGRequestScreenCaptureAccess": &cg.askScreen, "CGPreflightPostEventAccess": &cg.inputOK, "CGRequestPostEventAccess": &cg.askInput,
		"CGEventCreateMouseEvent": &cg.mouse, "CGEventCreateKeyboardEvent": &cg.key, "CGEventKeyboardSetUnicodeString": &cg.unicode, "CGEventPost": &cg.post, "CGEventSetIntegerValueField": &cg.setField}),
		load(f, map[string]any{"CFDataGetBytePtr": &cg.cfBytes, "CFDataGetLength": &cg.cfLen, "CFRelease": &cg.cfRelease})); err != nil {
		return nil, err
	}
	if !cg.screenOK() {
		cg.askScreen()
		return nil, errors.New("Kullanıcı ekran kaydına izin vermeli: Sistem Ayarları > Gizlilik ve Güvenlik > Ekran ve Sistem Ses Kaydı > lms-agent")
	}
	s := &screen{display: cg.mainDisplay(), down: -1, canType: cg.inputOK()}
	if !s.canType {
		cg.askInput()
		fmt.Fprintln(os.Stderr, tr("Yalnızca izleyebilirsiniz. Denetim için kullanıcı izin vermeli: Sistem Ayarları > Gizlilik ve Güvenlik > Erişilebilirlik > lms-agent"))
	}
	return s, nil
}

func (s *screen) capture() (*image.RGBA, error) {
	if cg.createImage == nil {
		return shot()
	}
	i := cg.createImage(s.display)
	if i == 0 {
		return shot()
	}
	defer cg.releaseImage(i)
	w, h, row := int(cg.width(i)), int(cg.height(i)), int(cg.perRow(i))
	d := cg.copyData(cg.provider(i))
	if d == 0 {
		return shot()
	}
	defer cg.cfRelease(d)
	n := int(cg.cfLen(d))
	if w == 0 || h == 0 || row < w*4 || n < (h-1)*row+w*4 {
		return shot()
	}
	ptr := cg.cfBytes(d)
	src := unsafe.Slice(*(**byte)(unsafe.Pointer(&ptr)), n)
	k := 1
	if p := int(cg.pixelsWide(s.display)); p > 0 && w >= 2*p { // Retina: yarı çözünürlük yeterli
		k = 2
	}
	out := image.NewRGBA(image.Rect(0, 0, w/k, h/k))
	for y := 0; y < h/k; y++ {
		in, o := src[y*k*row:], out.Pix[y*out.Stride:]
		for x := 0; x < w/k; x++ {
			a, b := x*k*4, x*4
			o[b], o[b+1], o[b+2], o[b+3] = in[a+2], in[a+1], in[a], 255 // BGRA -> RGBA
		}
	}
	return out, nil
}

// shot, macOS'un kendi aracıyla tek kare alır.
func shot() (*image.RGBA, error) {
	d, err := os.MkdirTemp("", "lms")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(d)
	p := filepath.Join(d, "k.jpg")
	if b, err := exec.Command("/usr/sbin/screencapture", "-x", "-m", "-t", "jpg", p).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, b)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	i, err := jpeg.Decode(f)
	if err != nil {
		return nil, err
	}
	out := image.NewRGBA(i.Bounds())
	draw.Draw(out, out.Rect, i, i.Bounds().Min, draw.Src)
	return out, nil
}

var special = map[string]uint16{"Enter": 36, "Backspace": 51, "Tab": 48, "Escape": 53, "Delete": 117, "ArrowLeft": 123, "ArrowRight": 124, "ArrowDown": 125, "ArrowUp": 126, "Home": 115, "End": 119, "PageUp": 116, "PageDown": 121}

func send(ev uintptr) {
	if ev != 0 {
		cg.post(0, ev) // kCGHIDEventTap
		cg.cfRelease(ev)
	}
}

func click(ev uintptr, n int64) {
	if ev != 0 {
		cg.setField(ev, 1, n) // kCGMouseEventClickState
		send(ev)
	}
}

func (s *screen) input(e inputEvent) {
	if !s.canType {
		return
	}
	switch e.Type {
	case "mouse":
		x, y := float64(cg.pixelsWide(s.display))*clamp(e.X), float64(cg.pixelsHigh(s.display))*clamp(e.Y)
		if e.Button < 0 || e.Button > 2 {
			return
		}
		// Tarayıcı: 0 sol, 1 orta, 2 sağ. macOS: 0 sol, 1 sağ, 2 orta.
		btn := [3]uint32{0, 2, 1}
		down, up, drag := [3]uint32{1, 25, 3}, [3]uint32{2, 26, 4}, [3]uint32{6, 27, 7}
		switch e.Action {
		case "down":
			if l := s.last; l.button == e.Button && time.Since(l.at) < 500*time.Millisecond && math.Abs(l.x-x) < 5 && math.Abs(l.y-y) < 5 {
				s.clicks++
			} else {
				s.clicks = 1
			}
			s.last.at, s.last.x, s.last.y, s.last.button = time.Now(), x, y, e.Button
			s.down = e.Button
			click(cg.mouse(0, down[e.Button], x, y, btn[e.Button]), s.clicks)
		case "up":
			s.down = -1
			click(cg.mouse(0, up[e.Button], x, y, btn[e.Button]), max(s.clicks, 1))
		default:
			if s.down >= 0 {
				send(cg.mouse(0, drag[s.down], x, y, btn[s.down]))
			} else {
				send(cg.mouse(0, 5, x, y, 0))
			}
		}
	case "key":
		code, ok := special[e.Key]
		u := utf16.Encode([]rune(e.Key))
		if !ok && (len([]rune(e.Key)) != 1 || len(u) == 0) {
			return
		}
		for _, d := range []bool{true, false} {
			ev := cg.key(0, code, d)
			if ev != 0 && !ok { // karakter, klavye düzeninden bağımsız gönderilir
				cg.unicode(ev, uintptr(len(u)), &u[0])
			}
			send(ev)
		}
	}
}
