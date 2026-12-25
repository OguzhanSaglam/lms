package main

import (
	"fmt"
	"os"
	"os/exec"
)

const bin, plist = "/usr/local/bin/lms-agent", "/Library/LaunchDaemons/local.kurum.lms-agent.plist"

func defaultDir() string { return "/Library/Application Support/LMS" }

func serve(dir string) error { return foreground(dir) }

func installService(dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self != bin {
		b, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := os.WriteFile(bin, b, 0o755); err != nil {
			return err
		}
	}
	p := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.kurum.lms-agent</string><key>ProgramArguments</key><array><string>%s</string><string>run</string><string>--dir</string><string>%s</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ProcessType</key><string>Background</string></dict></plist>
`, bin, dir)
	if err := os.WriteFile(plist, []byte(p), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", plist).CombinedOutput(); err != nil {
		return fmt.Errorf("launchd: %s", out)
	}
	return nil
}

func uninstallService() error {
	out, err := exec.Command("launchctl", "bootout", "system", plist).CombinedOutput()
	_ = os.Remove(plist)
	_ = os.Remove(bin)
	if err != nil {
		return fmt.Errorf("launchd: %s", out)
	}
	return nil
}
