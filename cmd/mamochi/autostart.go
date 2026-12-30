package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const autostartName = "Mamochi"

// installAutostart makes Mamochi start watching at login for this user
// only. Nothing needs administrator rights.
func installAutostart(exe string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", autostartName, "/t", "REG_SZ", "/d", `"`+exe+`" watch`, "/f")
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("could not add the startup entry: %v %s", err, strings.TrimSpace(string(out)))
		}
		return `HKCU\...\Run\` + autostartName, nil
	case "darwin":
		p := filepath.Join(home, "Library", "LaunchAgents", "fun.mamochi.agent.plist")
		logf := filepath.Join(home, "Library", "Logs", "mamochi.log")
		plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>fun.mamochi.agent</string>
  <key>ProgramArguments</key><array><string>` + xmlEscape(exe) + `</string><string>watch</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>` + xmlEscape(logf) + `</string>
  <key>StandardErrorPath</key><string>` + xmlEscape(logf) + `</string>
</dict></plist>
`
		if err := writeFile(p, plist); err != nil {
			return "", err
		}
		_ = exec.Command("launchctl", "load", "-w", p).Run()
		return p, nil
	default:
		if _, err := exec.LookPath("systemctl"); err == nil {
			p := filepath.Join(home, ".config", "systemd", "user", "mamochi.service")
			unit := "[Unit]\nDescription=Mamochi guardian\nAfter=network-online.target\n\n[Service]\nExecStart=" +
				systemdQuote(exe) + " watch\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=default.target\n"
			if err := writeFile(p, unit); err != nil {
				return "", err
			}
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
			if out, err := exec.Command("systemctl", "--user", "enable", "--now", "mamochi.service").CombinedOutput(); err == nil {
				return p, nil
			} else {
				_ = os.Remove(p)
				_ = out
			}
		}
		p := filepath.Join(home, ".config", "autostart", "mamochi.desktop")
		desk := "[Desktop Entry]\nType=Application\nName=Mamochi\nExec=\"" + exe + "\" watch\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
		return p, writeFile(p, desk)
	}
}

func uninstallAutostart() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("reg", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", autostartName, "/f").CombinedOutput()
		if err != nil {
			return fmt.Errorf("no startup entry found (%s)", strings.TrimSpace(string(out)))
		}
		return nil
	case "darwin":
		p := filepath.Join(home, "Library", "LaunchAgents", "fun.mamochi.agent.plist")
		_ = exec.Command("launchctl", "unload", "-w", p).Run()
		return removeIfExists(p)
	default:
		p := filepath.Join(home, ".config", "systemd", "user", "mamochi.service")
		if _, err := os.Stat(p); err == nil {
			_ = exec.Command("systemctl", "--user", "disable", "--now", "mamochi.service").Run()
			_ = os.Remove(p)
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		}
		return removeIfExists(filepath.Join(home, ".config", "autostart", "mamochi.desktop"))
	}
}

func writeFile(p, body string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(body), 0o644)
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func systemdQuote(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
	}
	return s
}
