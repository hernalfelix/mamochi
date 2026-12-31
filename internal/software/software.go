// Package software lists the programs installed on this device. The list
// stays on the device: it is only compared with the exploited
// vulnerability catalog that comes down with the intel feed.
package software

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
)

// Inventory returns installed software plus an entry for the operating
// system itself ("@os:linux", "@os:darwin", "@os:windows").
func Inventory() []detect.Software {
	out := []detect.Software{{Name: "@os:" + runtime.GOOS}}
	switch runtime.GOOS {
	case "linux":
		out = append(out, linux()...)
	case "darwin":
		out = append(out, darwin()...)
	case "windows":
		out = append(out, windows()...)
	}
	return dedupe(out)
}

func run(name string, args ...string) []byte {
	if _, err := exec.LookPath(name); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, _ := exec.CommandContext(ctx, name, args...).Output()
	return b
}

func linux() []detect.Software {
	var out []detect.Software
	add := func(b []byte, src string) {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			name, ver, _ := strings.Cut(sc.Text(), "\t")
			if name != "" {
				out = append(out, detect.Software{Name: name, Version: ver, ID: name, Source: src})
			}
		}
	}
	add(run("dpkg-query", "-W", "-f=${Package}\t${Version}\n"), "dpkg")
	if len(out) == 0 {
		add(run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"), "rpm")
	}
	if b := run("flatpak", "list", "--app", "--columns=name,version,application"); b != nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if f := strings.Split(sc.Text(), "\t"); len(f) == 3 && f[0] != "" {
				out = append(out, detect.Software{Name: f[0], Version: f[1], ID: f[2], Source: "flatpak"})
			}
		}
	}
	if b := run("snap", "list"); b != nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] != "Name" {
				out = append(out, detect.Software{Name: f[0], Version: f[1], ID: f[0], Source: "snap"})
			}
		}
	}
	return out
}

func darwin() []detect.Software {
	var out []detect.Software
	home, _ := os.UserHomeDir()
	for _, dir := range []string{"/Applications", filepath.Join(home, "Applications")} {
		apps, _ := filepath.Glob(filepath.Join(dir, "*.app"))
		for _, a := range apps {
			s := detect.Software{Name: strings.TrimSuffix(filepath.Base(a), ".app"), Source: "mac"}
			s.Version = plistVersion(filepath.Join(a, "Contents", "Info.plist"))
			out = append(out, s)
		}
	}
	return out
}

// plistVersion reads CFBundleShortVersionString from an XML plist. Binary
// plists are skipped (the version is optional).
func plistVersion(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("<?xml")) {
		return ""
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	key := ""
	for {
		t, err := d.Token()
		if err != nil {
			return ""
		}
		if se, ok := t.(xml.StartElement); ok {
			var text string
			if se.Name.Local == "key" || se.Name.Local == "string" {
				if d.DecodeElement(&text, &se) != nil {
					return ""
				}
			}
			if se.Name.Local == "key" {
				key = text
			} else if se.Name.Local == "string" && key == "CFBundleShortVersionString" {
				return text
			}
		}
	}
}

func windows() []detect.Software {
	var out []detect.Software
	for _, root := range []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
		`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	} {
		out = append(out, parseReg(run("reg", "query", root, "/s"))...)
	}
	return out
}

// parseReg reads `reg query /s` output: keys followed by "    Name    REG_SZ    value" lines.
func parseReg(b []byte) []detect.Software {
	var out []detect.Software
	var cur detect.Software
	flush := func() {
		if cur.Name != "" {
			cur.ID, cur.Source = cur.Name, "windows"
			out = append(out, cur)
		}
		cur = detect.Software{}
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, "HKEY_") {
			flush()
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || !strings.HasPrefix(f[1], "REG_") {
			continue
		}
		val := strings.Join(f[2:], " ")
		switch f[0] {
		case "DisplayName":
			cur.Name = val
		case "DisplayVersion":
			cur.Version = val
		}
	}
	flush()
	return out
}

func dedupe(in []detect.Software) []detect.Software {
	seen := map[string]bool{}
	var out []detect.Software
	for _, s := range in {
		k := strings.ToLower(s.Name)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}
