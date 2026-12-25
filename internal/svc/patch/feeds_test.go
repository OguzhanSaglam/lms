package patch

import (
	"strings"
	"testing"
)

func TestParseAPT(t *testing.T) {
	ps, err := ParseAPT(strings.NewReader("Package: openssl\nVersion: 3.0.13-0ubuntu3.4\nDescription: x\n devam: y\n\nPackage: openssl\nVersion: 3.0.13-0ubuntu3.10\n\nPackage: curl\nVersion: 8.5.0-2ubuntu10.6\n"), false, "Ubuntu 24.04", "")
	if err != nil || len(ps) != 2 {
		t.Fatal(err, ps)
	}
	if !strings.Contains(string(ps[0].Detection), "0ubuntu3.10") { // metin sırası değil, sürüm sırası
		t.Fatal(string(ps[0].Detection))
	}
}

func TestParseMSRC(t *testing.T) {
	doc := `{"DocumentTracking":{"CurrentReleaseDate":"2026-12-08T08:00:00Z"},"Vulnerability":[
	{"CVE":"CVE-2026-1","Threats":[{"Type":1,"Description":{"Value":"Publicly Disclosed:No;Exploited:Yes"}}],"CVSSScoreSets":[{"BaseScore":7.8}],"Remediations":[{"SubType":"Security Update","Description":{"Value":"5048652"},"Supercedence":"5046617"},{"SubType":"Known Issue","Description":{"Value":"5048652"}}]},
	{"CVE":"CVE-2026-2","CVSSScoreSets":[{"BaseScore":9.8}],"Remediations":[{"SubType":"Security Update","Description":{"Value":"5048652"}},{"SubType":"Security Update","Description":{"Value":"Release Notes"}}]}]}`
	ps, err := ParseMSRC(strings.NewReader(doc))
	if err != nil || len(ps) != 1 {
		t.Fatal(err, ps)
	}
	x := ps[0]
	if x.VendorID != "KB5048652" || x.CVSS != 9.8 || !x.Exploited || x.Severity != "critical" || len(x.CVEs) != 2 || len(x.Supersedes) != 1 || x.Released != "2026-12-08" {
		t.Fatalf("%+v", x)
	}
}
