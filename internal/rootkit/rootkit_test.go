package rootkit

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, root, path, body string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func titles(c *Checker) string {
	var ts []string
	for _, f := range c.Run() {
		ts = append(ts, f.Title)
	}
	return strings.Join(ts, " | ")
}

func TestCleanSystem(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/modules", "ext4 1 0 - Live 0x0\nnvidia 2 0 - Live 0x0\n")
	write(t, root, "sys/module/ext4/initstate", "live\n")
	write(t, root, "sys/module/nvidia/initstate", "live\n")
	_ = os.MkdirAll(filepath.Join(root, "sys/module/kernel"), 0o755) // built-in, no initstate
	write(t, root, "proc/1/status", "Name:\tinit\nTgid:\t1\n")
	write(t, root, "etc/ld.so.preload", "# nothing\n")
	if got := titles(&Checker{Root: root, MaxPID: 50}); got != "" {
		t.Fatalf("clean system flagged: %s", got)
	}
}

func TestRootkitSigns(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/modules", "ext4 1 0 - Live 0x0\ndiamorphine 1 0 - Live 0x0\n")
	write(t, root, "sys/module/ext4/initstate", "live\n")
	write(t, root, "sys/module/sneaky/initstate", "live\n")
	write(t, root, "etc/ld.so.preload", "/usr/local/lib/libprocesshider.so\n")
	write(t, root, "usr/local/lib/libprocesshider.so", "x")
	got := titles(&Checker{Root: root, MaxPID: 50})
	for _, want := range []string{"Known rootkit loaded in the kernel: diamorphine", "Hidden kernel module: sneaky", "A library is forced into every program", "Rootkit file found: /usr/local/lib/libprocesshider.so"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

// On a real Linux system the hidden process sweep must not report threads
// or processes that start during the sweep.
func TestNoHiddenProcessesOnThisHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	for _, f := range (&Checker{Root: "/"}).hiddenProcesses() {
		t.Errorf("unexpected: %s", f.Title)
	}
}
