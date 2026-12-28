package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Kullanıcıya giden her Türkçe metnin İngilizcesi olmalı; işletim sistemine özgü dosyalar da taranır.
func TestAgentEnglish(t *testing.T) {
	re := regexp.MustCompile(`(?:tr|Tr|errors\.New|append\(bad, |Errorf)\(?"((?:[^"\\]|\\.)*)"|"([A-ZÇĞİÖŞÜ][^"]*[çğışöüÇĞİŞÖÜ][^"]*)"`)
	files, _ := filepath.Glob("*.go")
	more, _ := filepath.Glob("../../cmd/lms-agent/*.go")
	tur := regexp.MustCompile(`[çğışöüÇĞİŞÖÜ]`)
	unq := regexp.MustCompile(`(: ?%w.*|: %s|: )$`)
	for _, f := range append(files, more...) {
		if filepath.Base(f) == "i18n.go" || regexp.MustCompile(`_test\.go$`).MatchString(f) {
			continue
		}
		b, _ := os.ReadFile(f)
		b = regexp.MustCompile(`(?m)// .*$|^.*Log\.(Error|Warn|Info)\(.*$`).ReplaceAll(b, nil)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			s := strings.ReplaceAll(m[1]+m[2], `\n`, "\n")
			if !tur.MatchString(s) {
				continue
			}
			if _, ok := en[s]; ok {
				continue
			}
			if _, ok := en[unq.ReplaceAllString(s, "")]; !ok {
				t.Errorf("%s: İngilizcesi yok: %q", f, s)
			}
		}
	}
	SetLang("en")
	defer SetLang("tr")
	if s := trText("İçerik indirilemedi: içerik hash'i uyuşmuyor"); s != "The content could not be downloaded: the content hash does not match" {
		t.Fatal(s)
	}
}
