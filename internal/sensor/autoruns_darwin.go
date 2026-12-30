package sensor

import (
	"os"
	"path/filepath"
	"regexp"
)

func osName() string { return "macos" }

func watchedFiles(home string) []string {
	return []string{
		"/etc/hosts",
		"/etc/sudoers",
		filepath.Join(home, ".ssh", "authorized_keys"),
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".bash_profile"),
	}
}

var plistProgram = regexp.MustCompile(`(?s)<key>Program(?:Arguments)?</key>\s*(?:<array>\s*)?<string>([^<]+)</string>`)

func autoruns() ([]Autorun, error) {
	home, _ := os.UserHomeDir()
	var out []Autorun
	for _, dir := range []string{
		filepath.Join(home, "Library", "LaunchAgents"),
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
	} {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.plist"))
		for _, m := range matches {
			cmd := ""
			if b, err := os.ReadFile(m); err == nil {
				if g := plistProgram.FindSubmatch(b); g != nil {
					cmd = string(g[1])
				}
			}
			out = append(out, Autorun{Kind: "launchd", Name: filepath.Base(m), Command: cmd, Source: m})
		}
	}
	return out, nil
}
