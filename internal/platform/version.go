package platform

import "strings"

// CompareVersions, noktalı sürümleri sayısal parçalarına göre karşılaştırır ("10.2" > "9.8").
func CompareVersions(a, b string) int { return cmpPart(a, b) }

func splitDeb(v string) (epoch, up, rev string) {
	epoch = "0"
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, "0"
}

// CompareDebian, Debian politika kılavuzundaki sürüm sıralamasını uygular (epoch, upstream, revision, ~).
func CompareDebian(a, b string) int {
	ae, au, ar := splitDeb(a)
	be, bu, br := splitDeb(b)
	for _, x := range [][2]string{{ae, be}, {au, bu}, {ar, br}} {
		if c := cmpPart(x[0], x[1]); c != 0 {
			return c
		}
	}
	return 0
}

func order(s string, i int) int {
	if i >= len(s) || (s[i] >= '0' && s[i] <= '9') {
		return 0
	}
	c := s[i]
	switch {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	}
	return int(c) + 256
}

func digit(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }

func cmpPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !digit(a, i)) || (j < len(b) && !digit(b, j)) {
			x, y := order(a, i), order(b, j)
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		diff := 0
		for digit(a, i) && digit(b, j) {
			if diff == 0 {
				diff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if digit(a, i) {
			return 1
		}
		if digit(b, j) {
			return -1
		}
		if diff < 0 {
			return -1
		} else if diff > 0 {
			return 1
		}
	}
	return 0
}

// AgentUpdateMessage, agent sürümü imzalanırken ve doğrulanırken kullanılan metindir. Platform ve sürüm imzaya dahildir:
// imzalı eski ya da başka platforma ait bir dosya yeni sürüm gibi gösterilemez.
func AgentUpdateMessage(target, version, hash string) []byte {
	return []byte("lms-agent|" + target + "|" + version + "|" + hash)
}
