package platform

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Metrics, Prometheus metin formatında sayaç/gösterge/histogram sunan küçük kayıttır.
type Metrics struct {
	mu     sync.Mutex
	vals   map[string]float64
	kinds  map[string]string
	hist   map[string][]uint64
	histSm map[string]float64
}

var buckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

func NewMetrics() *Metrics {
	return &Metrics{vals: map[string]float64{}, kinds: map[string]string{}, hist: map[string][]uint64{}, histSm: map[string]float64{}}
}

func series(name string, labels []string) string {
	if len(labels) == 0 {
		return name
	}
	var b strings.Builder
	b.WriteString(name + "{")
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", labels[i], labels[i+1])
	}
	b.WriteString("}")
	return b.String()
}

func (m *Metrics) Add(name string, n float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kinds[name] = "counter"
	m.vals[series(name, labels)] += n
}

func (m *Metrics) Set(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kinds[name] = "gauge"
	m.vals[series(name, labels)] = v
}

func (m *Metrics) Get(name string, labels ...string) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vals[series(name, labels)]
}

func (m *Metrics) Observe(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kinds[name] = "histogram"
	k := series(name, labels)
	h := m.hist[k]
	if h == nil {
		h = make([]uint64, len(buckets)+1)
		m.hist[k] = h
	}
	for i, b := range buckets {
		if v <= b {
			h[i]++
		}
	}
	h[len(buckets)]++
	m.histSm[k] += v
}

func (m *Metrics) Write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.kinds))
	for n := range m.kinds {
		names = append(names, n)
	}
	sort.Strings(names)
	match := func(k, n string) bool { return k == n || strings.HasPrefix(k, n+"{") }
	for _, n := range names {
		fmt.Fprintf(w, "# TYPE %s %s\n", n, m.kinds[n])
		if m.kinds[n] != "histogram" {
			var keys []string
			for k := range m.vals {
				if match(k, n) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "%s %g\n", k, m.vals[k])
			}
			continue
		}
		for k, h := range m.hist {
			if !match(k, n) {
				continue
			}
			lbl := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(k, n), "{"), "}")
			sep := ""
			if lbl != "" {
				sep = ","
			}
			for i, b := range buckets {
				fmt.Fprintf(w, "%s_bucket{%s%sle=\"%g\"} %d\n", n, lbl, sep, b, h[i])
			}
			fmt.Fprintf(w, "%s_bucket{%s%sle=\"+Inf\"} %d\n", n, lbl, sep, h[len(buckets)])
			fmt.Fprintf(w, "%s_sum{%s} %g\n%s_count{%s} %d\n", n, lbl, m.histSm[k], n, lbl, h[len(buckets)])
		}
	}
}
