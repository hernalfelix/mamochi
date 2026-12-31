package detect

import (
	"strings"
	"testing"

	"github.com/hernalfelix/mamochi/internal/sensor"
)

func TestHackFrameworks(t *testing.T) {
	snap := sensor.Snapshot{Processes: []sensor.Process{
		{PID: 1, Name: "systemd", Exe: "/usr/lib/systemd/systemd"},
		{PID: 10, PPID: 1, Name: "artex", Exe: "/opt/artex/artex", Cmdline: "/opt/artex/artex serve"},
		{PID: 11, PPID: 10, Name: "artex-exec-wrap", Exe: "/opt/artex/artex-exec-wrap"}, // same tree: one finding
		{PID: 12, PPID: 11, Name: "sh", Exe: "/bin/sh"},
		{PID: 13, PPID: 12, Name: "nmap", Exe: "/usr/bin/nmap", Cmdline: "nmap -sV 10.0.0.0/24"},
		{PID: 20, PPID: 1, Name: "python3", Exe: "/usr/bin/python3", Cmdline: "python3 hexstrike_server.py --port 8888"},
		{PID: 30, PPID: 1, Name: "ollama", Exe: "/usr/local/bin/ollama", Cmdline: "ollama serve"},
		{PID: 31, PPID: 30, Name: "bash", Exe: "/bin/bash"},
		{PID: 32, PPID: 31, Name: "sqlmap", Exe: "/usr/bin/sqlmap"},
		// A person running nmap from a terminal is not flagged.
		{PID: 40, PPID: 1, Name: "bash", Exe: "/bin/bash"},
		{PID: 41, PPID: 40, Name: "nmap", Exe: "/usr/bin/nmap"},
		// Look-alikes.
		{PID: 50, PPID: 1, Name: "artexplorer", Exe: "/usr/bin/artexplorer"},
		{PID: 51, PPID: 1, Name: "python3", Exe: "/usr/bin/python3", Cmdline: "python3 -m cairo_demo"},
	}}
	var titles []string
	for _, f := range Behavior(snap, nil, nil) {
		titles = append(titles, f.Title)
	}
	got := strings.Join(titles, " | ")
	for _, want := range []string{"AI hacking framework running: ARTEX", "AI hacking framework running: HexStrike AI", "ARTEX is running the attack tool nmap", "is running the attack tool sqlmap"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	if strings.Count(got, "framework running: ARTEX") != 1 {
		t.Errorf("ARTEX tree must be reported once: %s", got)
	}
	if len(titles) != 5 { // plus the existing "Ollama is running shell commands"
		t.Errorf("expected exactly 5 findings, got %d: %s", len(titles), got)
	}
}
