package itsm

import (
	"testing"
	"time"
)

func TestCalendar(t *testing.T) {
	h := [2]string{"09:00", "18:00"}
	c := &Calendar{Timezone: "Europe/Istanbul", Hours: map[string][2]string{"1": h, "2": h, "3": h, "4": h, "5": h}, Holidays: []string{"2027-01-01"}}
	l, _ := time.LoadLocation("Europe/Istanbul")
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, l)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, x := range []struct {
		from string
		d    time.Duration
		want string
	}{
		{"2026-12-24 10:00", 4 * time.Hour, "2026-12-24 14:00"},
		{"2026-12-25 16:00", 4 * time.Hour, "2026-12-28 11:00"},    // cuma → pazartesi
		{"2026-12-26 12:00", time.Hour, "2026-12-28 10:00"},        // hafta sonu açılan
		{"2026-12-31 17:00", 2 * time.Hour, "2027-01-04 10:00"},    // yılbaşı tatili + hafta sonu
		{"2026-12-24 07:00", 9 * time.Hour, "2026-12-24 18:00"},    // mesai öncesi, tam gün
		{"2026-12-24 22:00", 30 * time.Minute, "2026-12-25 09:30"}, // mesai sonrası
	} {
		got := c.Add(at(x.from), x.d)
		if !got.Equal(at(x.want)) {
			t.Errorf("%s + %s = %s, beklenen %s", x.from, x.d, got.In(l), x.want)
		}
		if b := c.Between(at(x.from), got); b != x.d {
			t.Errorf("%s: geri hesap %s, beklenen %s", x.from, b, x.d)
		}
	}
	var none *Calendar
	if n := at("2026-12-26 12:00"); !none.Add(n, time.Hour).Equal(n.Add(time.Hour)) {
		t.Error("takvimsiz SLA 7/24 işlemeli")
	}
}
