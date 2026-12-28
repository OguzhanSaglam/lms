package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kurum/lms/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const name = "LMSAgent"

func defaultDir() string { return filepath.Join(os.Getenv("ProgramData"), "LMS") }

type handler struct{ dir string }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- loop(ctx, h.dir) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1 // SCM kurtarma ayarı yeniden başlatır
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func serve(dir string) error {
	if is, err := svc.IsWindowsService(); err == nil && is {
		return svc.Run(name, handler{dir})
	}
	return foreground(dir)
}

func installService(dir string) error {
	dst := filepath.Join(os.Getenv("ProgramFiles"), "LMS", "lms-agent.exe")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(self, dst) {
		b, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o755); err != nil {
			return err
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("yönetici olarak çalıştırın: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(name); err == nil { // önceki kurulumdan kalan servis
		_ = stop(s)
		_ = s.Delete()
		s.Close()
	}
	s, err := m.CreateService(name, dst, mgr.Config{DisplayName: "LMS Agent", Description: agent.Tr("LMS uç nokta yönetimi"), StartType: mgr.StartAutomatic, DelayedAutoStart: true}, "run", "--dir", dir)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400); err != nil {
		return err
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	if err := s.Start(); err != nil {
		return err
	}
	fmt.Println(agent.Tr("Servis kuruldu ve başlatıldı."))
	return nil
}

// stop, servisi durdurur ve sürecin kapanmasını bekler; veri klasörü ancak ondan sonra silinebilir.
func stop(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	for i := 0; i < 300 && err == nil && st.State != svc.Stopped; i++ {
		time.Sleep(100 * time.Millisecond)
		st, err = s.Query()
	}
	if err == nil && st.State != svc.Stopped {
		return errors.New("servis durdurulamadı")
	}
	time.Sleep(300 * time.Millisecond)
	return err
}

func uninstallService(keepBinary bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := stop(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	dst := filepath.Join(os.Getenv("ProgramFiles"), "LMS")
	_ = os.Remove(filepath.Join(dst, "lms-agent.exe.old"))
	if keepBinary { // dosyayı MSI siler
		return nil
	}
	// Çalışan dosya kendini silemez; bu süreç kapandıktan sonra ayrı bir süreç klasörü siler.
	c := exec.Command("cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "` + dst + `"`, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_BREAKAWAY_FROM_JOB}
	if c.Start() != nil {
		c = exec.Command("cmd.exe")
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "` + dst + `"`, CreationFlags: windows.CREATE_NO_WINDOW}
		return c.Start()
	}
	return nil
}

var langID = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage")

func systemLang() string {
	const turkish = 0x1f
	if l, _, _ := langID.Call(); l&0x3ff == turkish || os.Getenv("LMS_LANG") == "tr" {
		return "tr"
	}
	return "en"
}
