package main

import (
	"fmt"
	"os"
	"os/exec"
)

const bin, unit = "/usr/local/bin/lms-agent", "/etc/systemd/system/lms-agent.service"

func defaultDir() string { return "/var/lib/lms-agent" }

func serve(dir string) error { return foreground(dir) }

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

func installService(dir string) error {
	if err := copySelf(bin); err != nil {
		return err
	}
	u := fmt.Sprintf(`[Unit]
Description=LMS uç nokta agent'ı
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s run --dir %s
Restart=always
RestartSec=5
CPUWeight=20
IOWeight=20
MemoryMax=300M

[Install]
WantedBy=multi-user.target
`, bin, dir)
	if err := os.WriteFile(unit, []byte(u), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemd: %s", out)
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "lms-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("systemd: %s", out)
	}
	fmt.Println("Servis kuruldu ve başlatıldı.")
	return nil
}

func uninstallService() error {
	out, err := exec.Command("systemctl", "disable", "--now", "lms-agent").CombinedOutput()
	_ = os.Remove(unit)
	_ = os.Remove(bin)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if err != nil {
		return fmt.Errorf("systemd: %s", out)
	}
	return nil
}
