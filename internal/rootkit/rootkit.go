// Package rootkit looks for signs that something is hiding inside the
// operating system: processes missing from the process list, kernel modules
// that hide themselves, known rootkit modules and library preload hijacks.
//
// Checks only read; nothing is changed. On systems without the needed
// interfaces (macOS, Windows for now) they return nothing.
package rootkit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/detect"
)

// Category of rootkit findings.
const Category = "rootkit"

// knownModules are kernel modules of public Linux rootkits.
var knownModules = regexp.MustCompile(`^(diamorphine|reptile|reptile_module|suterusu|adore|adore_ng|kovid|rkduck|singularity|puszek|nuk3gh0st|khook|kopycat|bdvl|enyelkm|lkm_rootkit|rootkit)$`)

// knownFiles are files left by public userland and kernel rootkits.
var knownFiles = []string{
	"/etc/ld.so.preload.d", // not used by glibc, but planted by some kits
	"/usr/local/lib/libprocesshider.so",
	"/usr/lib/libprocesshider.so",
	"/lib/udev/reptile",
	"/reptile",
	"/usr/lib/libjynx.so",
	"/lib/libselinux.so.4", // Azazel / bedevil disguise
	"/etc/bdvl.so",
	"/lib/x86_64-linux-gnu/libkeyutils.so.1.9", // Ebury
}

// exists reports whether a process or thread id is in use. On the real
// system a signal-0 probe is far cheaper than reading /proc.
func (c *Checker) exists(pid int) bool {
	if c.Root == "/" {
		if ok, known := alive(pid); known {
			return ok
		}
	}
	_, err := os.Stat(c.p("proc", strconv.Itoa(pid), "status"))
	return err == nil
}

// Checker runs the checks against a filesystem root ("/" normally).
type Checker struct {
	Root string
	// MaxPID bounds the hidden process sweep.
	MaxPID int
}

// Check runs every check that applies to this operating system.
func Check() []detect.Finding {
	if runtime.GOOS != "linux" {
		return nil
	}
	return (&Checker{Root: "/"}).Run()
}

func (c *Checker) p(parts ...string) string {
	return filepath.Join(append([]string{c.Root}, parts...)...)
}

// Run returns all findings.
func (c *Checker) Run() []detect.Finding {
	var out []detect.Finding
	out = append(out, c.preload()...)
	out = append(out, c.modules()...)
	out = append(out, c.files()...)
	out = append(out, c.hiddenProcesses()...)
	return out
}

func finding(key, title string, sev detect.Severity, why ...string) detect.Finding {
	sum := sha256.Sum256([]byte(string(baseline.Rootkit) + "\x00" + key))
	return detect.Finding{
		ID:       hex.EncodeToString(sum[:])[:12],
		Change:   baseline.Change{Kind: baseline.Rootkit, Key: key},
		Title:    title,
		Severity: sev,
		Category: Category,
		Why:      why,
		Actions:  []detect.Action{detect.Trust, detect.Review},
	}
}

// preload: /etc/ld.so.preload forces a library into every program. Almost
// no normal system uses it; userland rootkits (libprocesshider, Azazel,
// Jynx, bedevil) live there.
func (c *Checker) preload() []detect.Finding {
	b, err := os.ReadFile(c.p("etc", "ld.so.preload"))
	if err != nil {
		return nil
	}
	var libs []string
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		libs = append(libs, strings.Fields(line)...)
	}
	if len(libs) == 0 {
		return nil
	}
	f := finding("ld.so.preload|"+strings.Join(libs, ","), "A library is forced into every program", detect.High,
		"/etc/ld.so.preload loads "+strings.Join(libs, ", ")+" into every program that starts.",
		"This is how userland rootkits hide files, processes and connections. Unless you set it up yourself, have it looked at.")
	f.Path = "/etc/ld.so.preload"
	return []detect.Finding{f}
}

// modules compares what the kernel lists in /proc/modules with what sysfs
// knows, and looks for rootkit module names.
func (c *Checker) modules() []detect.Finding {
	listed := map[string]bool{}
	fh, err := os.Open(c.p("proc", "modules"))
	if err != nil {
		return nil
	}
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 {
			listed[f[0]] = true
		}
	}
	fh.Close()
	var out []detect.Finding
	for name := range listed {
		if knownModules.MatchString(strings.ToLower(name)) {
			out = append(out, finding("module|"+name, "Known rootkit loaded in the kernel: "+name, detect.Critical,
				"The kernel module "+name+" belongs to a public rootkit. It can hide processes, files and network connections and give an attacker root.",
				"Disconnect the computer from the network and get help. A reinstall is usually the safe fix."))
		}
	}
	entries, err := os.ReadDir(c.p("sys", "module"))
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		// Only loadable modules have initstate; built-ins do not.
		state, err := os.ReadFile(c.p("sys", "module", name, "initstate"))
		if err != nil || strings.TrimSpace(string(state)) != "live" || listed[name] {
			continue
		}
		sev := detect.High
		if knownModules.MatchString(strings.ToLower(name)) {
			sev = detect.Critical
		}
		out = append(out, finding("hidden-module|"+name, "Hidden kernel module: "+name, sev,
			"The kernel module "+name+" is loaded but missing from the kernel's own module list.",
			"Hiding from that list is what kernel rootkits do. Legitimate drivers never hide."))
	}
	return out
}

func (c *Checker) files() []detect.Finding {
	var out []detect.Finding
	for _, f := range knownFiles {
		if _, err := os.Lstat(c.p(f)); err == nil {
			x := finding("file|"+f, "Rootkit file found: "+f, detect.High,
				f+" is a file used by a known Linux rootkit.",
				"Check what installed it. If you did not, treat this computer as compromised.")
			x.Path = f
			out = append(out, x)
		}
	}
	return out
}

// hiddenProcesses finds processes that exist (their /proc entry answers)
// but are missing from the /proc directory listing, the classic trick of
// kernel rootkits that hook directory reads.
func (c *Checker) hiddenProcesses() []detect.Finding {
	entries, err := os.ReadDir(c.p("proc"))
	if err != nil {
		return nil
	}
	listed := map[int]bool{}
	top := 0
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			listed[pid] = true
			if pid > top {
				top = pid
			}
		}
	}
	if len(listed) == 0 {
		return nil
	}
	max := c.MaxPID
	if max == 0 {
		max = top + 4096
		if b, err := os.ReadFile(c.p("proc", "sys", "kernel", "pid_max")); err == nil {
			if pm, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pm < max {
				max = pm
			}
		}
	}
	var out []detect.Finding
	for pid := 1; pid <= max; pid++ {
		if listed[pid] || !c.exists(pid) {
			continue
		}
		status, err := os.ReadFile(c.p("proc", strconv.Itoa(pid), "status"))
		if err != nil {
			continue
		}
		// Threads also answer but are never listed; only report real
		// processes (thread group leader == pid).
		name, tgid := "", -1
		for _, l := range strings.Split(string(status), "\n") {
			if v, ok := strings.CutPrefix(l, "Name:"); ok {
				name = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(l, "Tgid:"); ok {
				tgid, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
		if tgid != pid {
			continue
		}
		// It may simply have started after the listing, or exited while we
		// looked. A hidden process stays alive and unlisted across several
		// looks; a short-lived one does not.
		if !stillHidden(c, pid) {
			continue
		}
		f := finding("hidden-pid|"+name, "Hidden process: "+name+" (pid "+strconv.Itoa(pid)+")", detect.Critical,
			"Process "+strconv.Itoa(pid)+" ("+name+") is running but hidden from the process list.",
			"Only rootkits hide processes like this. Disconnect from the network and get help.")
		f.PID = int32(pid)
		out = append(out, f)
	}
	return out
}

func inListing(dir string, pid int) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	want := strconv.Itoa(pid)
	for _, e := range entries {
		if e.Name() == want {
			return true
		}
	}
	return false
}

// stillHidden re-checks a pid three times: it must exist both before and
// after each fresh listing and never appear in it.
func stillHidden(c *Checker, pid int) bool {
	dir := c.p("proc", strconv.Itoa(pid))
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(150 * time.Millisecond)
		}
		if _, err := os.Stat(dir); err != nil {
			return false
		}
		if inListing(c.p("proc"), pid) {
			return false
		}
		if _, err := os.Stat(dir); err != nil {
			return false
		}
	}
	return true
}
