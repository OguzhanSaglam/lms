package agent

import (
	"image"
	"unicode/utf16"
	"unsafe"

	"github.com/kbinani/screenshot"
	"golang.org/x/sys/windows"
)

var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	setCursorPos = user32.NewProc("SetCursorPos")
	mouseEvent   = user32.NewProc("mouse_event")
	keybdEvent   = user32.NewProc("keybd_event")
	vkKeyScan    = user32.NewProc("VkKeyScanW")
)

var sendInput = user32.NewProc("SendInput")

// keyInput, SendInput'un klavye için beklediği INPUT yapısıdır (64 bit).
type keyInput struct {
	typ   uint32
	_     uint32
	vk    uint16
	scan  uint16
	flags uint32
	time  uint32
	_     uint32
	extra uintptr
	_     [8]byte
}

func typeUnicode(s string) {
	const keyboard, unicode, up = 1, 4, 2
	var in []keyInput
	for _, u := range utf16.Encode([]rune(s)) {
		in = append(in, keyInput{typ: keyboard, scan: u, flags: unicode}, keyInput{typ: keyboard, scan: u, flags: unicode | up})
	}
	if len(in) > 0 {
		_, _, _ = sendInput.Call(uintptr(len(in)), uintptr(unsafe.Pointer(&in[0])), unsafe.Sizeof(in[0]))
	}
}

type screen struct{}

// newScreen: süreç DPI farkında olmazsa ölçekli ekranlarda (%125, %150) görüntü kırpılır, fare yanlış yere gider.
func newScreen() (*screen, error) {
	_, _, _ = user32.NewProc("SetProcessDPIAware").Call()
	return &screen{}, nil
}
func (*screen) capture() (*image.RGBA, error) { return screenshot.CaptureDisplay(0) }

var special = map[string]uintptr{"Enter": 0x0D, "Backspace": 0x08, "Tab": 0x09, "Escape": 0x1B, "Delete": 0x2E, "ArrowLeft": 0x25, "ArrowUp": 0x26, "ArrowRight": 0x27, "ArrowDown": 0x28, "Home": 0x24, "End": 0x23, "PageUp": 0x21, "PageDown": 0x22}

func (*screen) input(e inputEvent) {
	switch e.Type {
	case "mouse":
		b := screenshot.GetDisplayBounds(0)
		_, _, _ = setCursorPos.Call(uintptr(b.Min.X+int(float64(b.Dx())*clamp(e.X))), uintptr(b.Min.Y+int(float64(b.Dy())*clamp(e.Y))))
		f := map[string]map[int]uintptr{"down": {0: 0x02, 1: 0x20, 2: 0x08}, "up": {0: 0x04, 1: 0x40, 2: 0x10}}[e.Action][e.Button]
		if f != 0 {
			_, _, _ = mouseEvent.Call(f, 0, 0, 0, 0)
		}
	case "key":
		vk, ok := special[e.Key]
		var mods uintptr
		if r := []rune(e.Key); !ok && len(r) == 1 {
			x, _, _ := vkKeyScan.Call(uintptr(uint16(r[0])))
			if r[0] > 0xffff || int16(x) == -1 { // etkin klavye düzeninde olmayan karakter (ör. İngilizce klavyede ş)
				typeUnicode(e.Key)
				return
			}
			vk, mods = x&0xff, x>>8&7
		} else if !ok {
			return
		}
		m := []uintptr{}
		for bit, k := range map[uintptr]uintptr{1: 0x10, 2: 0x11, 4: 0x12} {
			if mods&bit != 0 {
				m = append(m, k)
			}
		}
		for _, k := range m {
			_, _, _ = keybdEvent.Call(k, 0, 0, 0)
		}
		_, _, _ = keybdEvent.Call(vk, 0, 0, 0)
		_, _, _ = keybdEvent.Call(vk, 0, 2, 0)
		for _, k := range m {
			_, _, _ = keybdEvent.Call(k, 0, 2, 0)
		}
	}
}
