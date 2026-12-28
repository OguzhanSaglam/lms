//go:build !windows

package main

import (
	"os"
	"strings"
)

// copySelf, çalışan dosyayı yerine atomik koyar. macOS, çalışan bir dosyanın üstüne yazılırsa süreci öldürür.
func copySelf(dst string) error {
	self, err := os.Executable()
	if err != nil || self == dst {
		return err
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst+".new", b, 0o755); err != nil {
		return err
	}
	return os.Rename(dst+".new", dst)
}

func systemLang() string {
	for _, k := range []string{"LMS_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "tr") {
				return "tr"
			}
			return "en"
		}
	}
	return "en"
}
