package detect

import (
	"strings"
	"testing"

	"github.com/hernalfelix/mamochi/internal/bait"
)

func TestBaitFinding(t *testing.T) {
	has := func(f Finding, a Action) bool {
		for _, x := range f.Actions {
			if x == a {
				return true
			}
		}
		return false
	}
	p := "/home/u/Documents/wallet-backup/seed-phrase.txt"
	if _, ok := BaitFinding(bait.Touch{Path: p, PID: 5, Exe: "/usr/libexec/tracker-miner-fs-3"}); ok {
		t.Fatal("search indexers read everything")
	}
	if _, ok := BaitFinding(bait.Touch{Path: p, PID: 5, Exe: "/tmp/tracker-miner-fs-3"}); !ok {
		t.Fatal("a fake indexer in /tmp must be reported")
	}
	f, _ := BaitFinding(bait.Touch{Path: p, PID: 5, Exe: "/tmp/.x/upd"})
	if f.Severity != Critical || !has(f, Kill) || !has(f, Quarantine) {
		t.Fatalf("%+v", f)
	}
	cat := bait.Touch{Path: p, PID: 5, Exe: "/usr/bin/cat", Args: []string{"cat", p}, Parents: []bait.Proc{{Name: "bash", Exe: "/usr/bin/bash"}, {Name: "claude", Exe: "/usr/local/bin/claude"}}}
	f, _ = BaitFinding(cat)
	if !strings.Contains(f.Title, "AI agent (claude)") || has(f, Quarantine) {
		t.Fatalf("%+v", f)
	}
	cat.Parents = cat.Parents[:1]
	if f, _ = BaitFinding(cat); strings.Contains(f.Title, "AI agent") || f.Severity != High {
		t.Fatalf("%+v", f)
	}
	py := func(script string) Finding {
		f, _ := BaitFinding(bait.Touch{Path: p, PID: 5, Exe: "/usr/bin/python3.12", Args: []string{"python3", script}})
		return f
	}
	a, b := py("/home/u/backup.py"), py("/tmp/x/steal.py")
	if a.ID == b.ID {
		t.Fatal("trusting one script must not trust another")
	}
	if b.Severity != Critical || has(b, Quarantine) {
		t.Fatalf("%+v", b)
	}
	f, _ = BaitFinding(bait.Touch{Path: p, PID: 5, Exe: "/usr/bin/python3.12", Args: []string{"python3", "-c", "open('/tmp/a.b').read()"}})
	if strings.Contains(strings.Join(f.Why, " "), "script") {
		t.Fatalf("code on the command line is not a script: %+v", f)
	}
	if f, _ = BaitFinding(bait.Touch{Path: p}); has(f, Kill) || has(f, Trust) || f.Severity != High {
		t.Fatalf("unknown program: %+v", f)
	}
}
