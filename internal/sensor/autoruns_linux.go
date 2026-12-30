package sensor

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

func osName() string { return "linux" }

func watchedFiles(home string) []string {
	return []string{
		"/etc/hosts",
		"/etc/passwd",
		"/etc/sudoers",
		"/etc/ld.so.preload",
		filepath.Join(home, ".ssh", "authorized_keys"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".profile"),
		filepath.Join(home, ".zshrc"),
	}
}

func autoruns() ([]Autorun, error) {
	home, _ := os.UserHomeDir()
	var out []Autorun
	// Desktop autostart entries.
	for _, dir := range []string{filepath.Join(home, ".config", "autostart"), "/etc/xdg/autostart"} {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.desktop"))
		for _, m := range matches {
			out = append(out, Autorun{Kind: "autostart", Name: filepath.Base(m), Command: desktopExec(m), Source: m})
		}
	}
	// systemd units enabled for the user or system.
	for _, dir := range []string{
		filepath.Join(home, ".config", "systemd", "user"),
		"/etc/systemd/system/multi-user.target.wants",
		"/etc/systemd/user/default.target.wants",
	} {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.service"))
		for _, m := range matches {
			out = append(out, Autorun{Kind: "service", Name: filepath.Base(m), Command: unitExec(m), Source: m})
		}
	}
	// cron entries.
	for _, f := range append([]string{"/etc/crontab"}, globAll("/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*")...) {
		for _, line := range cronLines(f) {
			out = append(out, Autorun{Kind: "cron", Name: filepath.Base(f), Command: line, Source: f})
		}
	}
	return out, nil
}

func globAll(patterns ...string) []string {
	var out []string
	for _, p := range patterns {
		m, _ := filepath.Glob(p)
		for _, f := range m {
			if st, err := os.Stat(f); err == nil && !st.IsDir() {
				out = append(out, f)
			}
		}
	}
	return out
}

func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, strings.TrimSpace(sc.Text()))
	}
	return lines
}

func desktopExec(path string) string {
	for _, l := range readLines(path) {
		if strings.HasPrefix(l, "Exec=") {
			return strings.TrimPrefix(l, "Exec=")
		}
	}
	return ""
}

func unitExec(path string) string {
	for _, l := range readLines(path) {
		if strings.HasPrefix(l, "ExecStart=") {
			return strings.TrimPrefix(l, "ExecStart=")
		}
	}
	return ""
}

func cronLines(path string) []string {
	var out []string
	for _, l := range readLines(path) {
		if l == "" || strings.HasPrefix(l, "#") || strings.Contains(strings.SplitN(l, " ", 2)[0], "=") {
			continue
		}
		out = append(out, l)
	}
	return out
}
