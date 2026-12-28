package main

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/kurum/lms/internal/agent"
)

const bin, unit = "/usr/local/bin/lms-agent", "/etc/systemd/system/lms-agent.service"

func defaultDir() string { return "/var/lib/lms-agent" }

func serve(dir string) error { return foreground(dir) }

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
	if out, err := exec.Command("sh", "-c", "systemctl enable lms-agent && systemctl restart lms-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("systemd: %s", out)
	}
	fmt.Println(agent.Tr("Servis kuruldu ve başlatıldı."))
	return nil
}

func uninstallService(bool) error {
	out, err := exec.Command("systemctl", "disable", "--now", "lms-agent").CombinedOutput()
	_ = os.Remove(unit)
	_ = os.Remove(bin)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if err != nil {
		return fmt.Errorf("systemd: %s", out)
	}
	return nil
}
