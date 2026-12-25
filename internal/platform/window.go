package platform

import (
	"time"
)

// Window, cihazın yerel saatine göre bakım penceresidir. Boşsa her an uygundur.
type Window struct {
	Start string `json:"start,omitempty"` // "20:00"
	End   string `json:"end,omitempty"`   // "06:00" (gece yarısını aşabilir)
	Days  []int  `json:"days,omitempty"`  // 0=pazar; boş: her gün
}

func clock(s string) (int, bool) {
	t, err := time.Parse("15:04", s)
	return t.Hour()*60 + t.Minute(), err == nil
}

func ValidClock(s string, emptyOK bool) bool {
	if s == "" {
		return emptyOK
	}
	_, ok := clock(s)
	return ok
}

func (w Window) Validate() error {
	if (w.Start == "") != (w.End == "") || !ValidClock(w.Start, true) || !ValidClock(w.End, true) {
		return Invalid("maintenance_window", "başlangıç ve bitiş SS:DD biçiminde olmalı")
	}
	for _, d := range w.Days {
		if d < 0 || d > 6 {
			return Invalid("maintenance_window.days", "0 ile 6 arasında olmalı")
		}
	}
	return nil
}

// Contains, t anının pencere içinde olup olmadığını söyler. Gece yarısını aşan pencerede
// gün koşulu, pencerenin başladığı güne uygulanır.
func (w Window) Contains(t time.Time) bool {
	a, ok1 := clock(w.Start)
	b, ok2 := clock(w.End)
	m, day := t.Hour()*60+t.Minute(), int(t.Weekday())
	in := true
	if ok1 && ok2 && a != b {
		if a < b {
			in = m >= a && m < b
		} else {
			in = m >= a || m < b
			if m < b {
				day = (day + 6) % 7
			}
		}
	}
	if !in || len(w.Days) == 0 {
		return in
	}
	for _, d := range w.Days {
		if d == day {
			return true
		}
	}
	return false
}
