package main

import (
	"fmt"
	"html"
	"os"
	"os/exec"
	"time"

	"github.com/kurum/lms/internal/agent"
)

const bin, plist, label = "/usr/local/bin/lms-agent", "/Library/LaunchDaemons/local.kurum.lms-agent.plist", "system/local.kurum.lms-agent"

func defaultDir() string { return "/Library/Application Support/LMS" }

func serve(dir string) error { return foreground(dir) }

// unload, servisi durdurur ve launchd kaydı gerçekten silinene kadar bekler.
func unload() {
	_ = exec.Command("launchctl", "bootout", label).Run()
	for i := 0; i < 50 && exec.Command("launchctl", "print", label).Run() == nil; i++ {
		time.Sleep(200 * time.Millisecond)
	}
}

func installService(dir string) error {
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	if err := copySelf(bin); err != nil {
		return err
	}
	p := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.kurum.lms-agent</string><key>ProgramArguments</key><array><string>%s</string><string>run</string><string>--dir</string><string>%s</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>5</integer><key>ProcessType</key><string>Interactive</string></dict></plist>
`, bin, html.EscapeString(dir))
	unload()
	if err := os.WriteFile(plist, []byte(p), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", "system", plist).CombinedOutput(); err != nil {
		return fmt.Errorf("launchd: %s", out)
	}
	fmt.Println(agent.Tr("Servis kuruldu ve başlatıldı."))
	return nil
}

func uninstallService(bool) error {
	unload()
	_ = os.Remove(bin)
	_ = os.Remove(bin + ".old")
	_ = exec.Command("pkgutil", "--forget", "local.kurum.lms-agent").Run()
	return os.Remove(plist)
}
