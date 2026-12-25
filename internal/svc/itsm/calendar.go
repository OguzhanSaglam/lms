package itsm

import (
	"time"
)

// Calendar, SLA süresinin yalnızca çalışma saatlerinde işlemesini sağlar.
type Calendar struct {
	Timezone string               `json:"timezone"`
	Hours    map[string][2]string `json:"hours"` // "1" pazartesi … "0" pazar → ["09:00","18:00"]
	Holidays []string             `json:"holidays"`
}

func (c *Calendar) loc() *time.Location {
	if l, err := time.LoadLocation(c.Timezone); err == nil {
		return l
	}
	return time.UTC
}

// span, verilen günün çalışma aralığını döndürür.
func (c *Calendar) span(d time.Time) (a, b time.Time, ok bool) {
	h, ok := c.Hours[string(rune('0'+int(d.Weekday())))]
	if !ok {
		return
	}
	ds := d.Format("2006-01-02")
	for _, x := range c.Holidays {
		if x == ds {
			return a, b, false
		}
	}
	s, e1 := time.ParseInLocation("2006-01-02 15:04", ds+" "+h[0], d.Location())
	e, e2 := time.ParseInLocation("2006-01-02 15:04", ds+" "+h[1], d.Location())
	return s, e, e1 == nil && e2 == nil && e.After(s)
}

// Add, t anına çalışma süresi ekler. Takvim yoksa 7/24 kabul edilir.
func (c *Calendar) Add(t time.Time, d time.Duration) time.Time {
	if c == nil || len(c.Hours) == 0 {
		return t.Add(d)
	}
	cur := t.In(c.loc())
	for i := 0; i < 3660; i++ {
		if a, b, ok := c.span(cur); ok {
			if cur.Before(a) {
				cur = a
			}
			if cur.Before(b) {
				if left := b.Sub(cur); d <= left {
					return cur.Add(d).UTC()
				} else {
					d -= left
				}
			}
		}
		cur = time.Date(cur.Year(), cur.Month(), cur.Day()+1, 0, 0, 0, 0, cur.Location())
	}
	return cur.UTC()
}

// Between, iki an arasındaki çalışma süresidir.
func (c *Calendar) Between(from, to time.Time) time.Duration {
	if !to.After(from) {
		return 0
	}
	if c == nil || len(c.Hours) == 0 {
		return to.Sub(from)
	}
	var sum time.Duration
	cur, end := from.In(c.loc()), to.In(c.loc())
	for i := 0; cur.Before(end) && i < 3660; i++ {
		if a, b, ok := c.span(cur); ok {
			if cur.After(a) {
				a = cur
			}
			if end.Before(b) {
				b = end
			}
			if b.After(a) {
				sum += b.Sub(a)
			}
		}
		cur = time.Date(cur.Year(), cur.Month(), cur.Day()+1, 0, 0, 0, 0, cur.Location())
	}
	return sum
}
