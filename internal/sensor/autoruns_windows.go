package sensor

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

func osName() string { return "windows" }

func watchedFiles(home string) []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return []string{
		filepath.Join(root, "System32", "drivers", "etc", "hosts"),
		filepath.Join(home, ".ssh", "authorized_keys"),
	}
}

var runKeys = []struct {
	root registry.Key
	name string
	path string
}{
	{registry.CURRENT_USER, "HKCU", `Software\Microsoft\Windows\CurrentVersion\Run`},
	{registry.CURRENT_USER, "HKCU", `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	{registry.LOCAL_MACHINE, "HKLM", `Software\Microsoft\Windows\CurrentVersion\Run`},
	{registry.LOCAL_MACHINE, "HKLM", `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	{registry.LOCAL_MACHINE, "HKLM", `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
}

func autoruns() ([]Autorun, error) {
	var out []Autorun
	for _, rk := range runKeys {
		k, err := registry.OpenKey(rk.root, rk.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(0)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			out = append(out, Autorun{Kind: "run-key", Name: n, Command: v, Source: rk.name + `\` + rk.path})
		}
		k.Close()
	}
	for _, dir := range []string{
		filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`),
		filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\StartUp`),
	} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() || e.Name() == "desktop.ini" {
				continue
			}
			p := filepath.Join(dir, e.Name())
			out = append(out, Autorun{Kind: "startup-folder", Name: e.Name(), Command: p, Source: dir})
		}
	}
	return out, nil
}
