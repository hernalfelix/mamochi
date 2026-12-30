package detect

import (
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

type fakeIntel map[string]int

func (f fakeIntel) Hash(h string) (Verdict, bool) {
	n, ok := f[h]
	return Verdict{Source: "collective", Reports: n, Severity: Critical}, ok
}

func (f fakeIntel) IP(ip string) (Verdict, bool) {
	n, ok := f[ip]
	return Verdict{Source: "Feodo Tracker", Detail: "botnet command server", Severity: Critical, Reports: n}, ok
}

func learned(s sensor.Snapshot) *baseline.Baseline {
	b := baseline.New()
	for i := 0; i < baseline.LearningScans; i++ {
		b.Learn(s)
	}
	return b
}

func base() sensor.Snapshot {
	return sensor.Snapshot{
		TakenAt:   time.Unix(0, 0),
		Processes: []sensor.Process{{PID: 1, Name: "init", Exe: "/sbin/init", SHA256: "aa"}},
		Listeners: []sensor.Listener{{Addr: "127.0.0.1", Port: 631, PID: 1, Exe: "/sbin/init"}},
		Autoruns:  []sensor.Autorun{{Kind: "service", Name: "cups.service", Command: "/usr/sbin/cupsd", Source: "/etc/systemd/system/x"}},
		Files:     []sensor.File{{Path: "/etc/hosts", SHA256: "h1"}, {Path: "/home/u/.ssh/authorized_keys", SHA256: "k1"}},
	}
}

func find(fs []Finding, kind baseline.Kind) *Finding {
	for i := range fs {
		if fs[i].Change.Kind == kind {
			return &fs[i]
		}
	}
	return nil
}

func TestLearnedStateIsQuiet(t *testing.T) {
	b := learned(base())
	if b.Learning() {
		t.Fatal("baseline should be out of learning after LearningScans scans")
	}
	if fs := Analyze(b.Diff(base()), nil); len(fs) != 0 {
		t.Fatalf("expected no findings for an unchanged device, got %+v", fs)
	}
}

func TestPersistenceFromTempIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Autoruns = append(s.Autoruns, sensor.Autorun{Kind: "autostart", Name: "update.desktop", Command: "/tmp/.x/upd", Source: "/home/u/.config/autostart/update.desktop"})
	f := find(Analyze(b.Diff(s), nil), baseline.NewAutorun)
	if f == nil || f.Severity != High {
		t.Fatalf("expected a high finding for an autostart from /tmp, got %+v", f)
	}
}

func TestEncodedPowershellAutorunIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Autoruns = append(s.Autoruns, sensor.Autorun{Kind: "run-key", Name: "Updater", Command: `powershell -w hidden -enc SQBFAFgA`, Source: `HKCU\Run`})
	if f := find(Analyze(b.Diff(s), nil), baseline.NewAutorun); f == nil || f.Severity != High {
		t.Fatalf("expected high for encoded powershell, got %+v", f)
	}
}

func TestAuthorizedKeysChangeIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Files[1].SHA256 = "k2"
	f := find(Analyze(b.Diff(s), nil), baseline.ChangedFile)
	if f == nil || f.Severity != High {
		t.Fatalf("expected high for authorized_keys change, got %+v", f)
	}
}

func TestCollectiveVerdictIsCritical(t *testing.T) {
	b := learned(base())
	s := base()
	s.Downloads = []sensor.File{{Path: "/home/u/Downloads/invoice.pdf.exe", SHA256: "bad"}}
	f := find(Analyze(b.Diff(s), fakeIntel{"bad": 7}), baseline.NewDownload)
	if f == nil || f.Severity != Critical {
		t.Fatalf("expected critical for a collective-flagged hash, got %+v", f)
	}
}

func TestAgentStartedByShellIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Processes = append(s.Processes, sensor.Process{PID: 42, PPID: 41, Parent: "bash", Name: "ollama", Exe: "/home/u/.local/bin/ollama", Cmdline: "ollama serve"})
	f := find(Analyze(b.Diff(s), nil), baseline.NewProgram)
	if f == nil || f.Category != string(LLMRuntime) || f.Severity != High {
		t.Fatalf("expected a high LLM runtime finding, got %+v", f)
	}
}

func TestBrowserRemoteDebuggingIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Processes = append(s.Processes, sensor.Process{PID: 50, Name: "chrome", Exe: "/opt/google/chrome/chrome", Cmdline: "chrome --remote-debugging-port=9222 --user-data-dir=/home/u/.config/google-chrome"})
	s.Listeners = append(s.Listeners, sensor.Listener{Addr: "127.0.0.1", Port: 9222, PID: 50, Exe: "/opt/google/chrome/chrome"})
	fs := Analyze(b.Diff(s), nil)
	if f := find(fs, baseline.NewProgram); f == nil || f.Category != string(BrowserControl) || f.Severity != High {
		t.Fatalf("expected high browser-control finding for the process, got %+v", f)
	}
	if f := find(fs, baseline.NewListener); f == nil || f.Severity != High {
		t.Fatalf("expected high finding for port 9222, got %+v", f)
	}
}

func TestExposedModelServerIsHigh(t *testing.T) {
	b := learned(base())
	s := base()
	s.Listeners = append(s.Listeners, sensor.Listener{Addr: "0.0.0.0", Port: 11434, PID: 9})
	if f := find(Analyze(b.Diff(s), nil), baseline.NewListener); f == nil || f.Severity != High {
		t.Fatalf("expected high for Ollama open to the network, got %+v", f)
	}
}

func TestNewAIEgressAndTrust(t *testing.T) {
	b := learned(base())
	s := base()
	s.AIEgress = []sensor.Egress{{PID: 77, Exe: "/tmp/agent", Service: "OpenAI API", Remote: "1.2.3.4:443"}}
	changes := b.Diff(s)
	f := find(Analyze(changes, nil), baseline.NewAIEgress)
	if f == nil || f.Severity != High {
		t.Fatalf("expected high for a temp program calling an AI API, got %+v", f)
	}
	b.Trust(f.Change)
	if fs := Analyze(b.Diff(s), nil); find(fs, baseline.NewAIEgress) != nil {
		t.Fatal("trusted egress should not be reported again")
	}
}

func TestFindingIDsAreStable(t *testing.T) {
	c := baseline.Change{Kind: baseline.NewProgram, Key: "/x", Process: &sensor.Process{Exe: "/x"}}
	if findingID(c) != findingID(c) || len(findingID(c)) != 12 {
		t.Fatal("finding ids must be stable 12-char ids")
	}
}
