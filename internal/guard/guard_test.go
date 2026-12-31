package guard

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/sensor"
	"github.com/hernalfelix/mamochi/internal/state"
)

func TestLearnThenDetectThenQuarantine(t *testing.T) {
	home := t.TempDir()
	g, err := Open(state.Dir(filepath.Join(home, "state")))
	if err != nil {
		t.Fatal(err)
	}
	snap := sensor.Snapshot{TakenAt: time.Now(), Processes: []sensor.Process{{PID: 1, Exe: "/sbin/init", SHA256: "aa"}}}
	g.Collect = func(sensor.Options) sensor.Snapshot { return snap }

	for i := 0; i < baseline.LearningScans; i++ {
		r, err := g.Scan()
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Findings) != 0 {
			t.Fatal("no findings while learning")
		}
	}
	if m := MoodOf(state.Report{Scans: 3}); m.State != "calm" {
		t.Fatalf("quiet report should be calm, got %s", m.State)
	}

	payload := filepath.Join(home, "Downloads", "invoice.pdf.exe")
	os.MkdirAll(filepath.Dir(payload), 0o755)
	os.WriteFile(payload, []byte("MZ fake"), 0o755)
	snap.Downloads = []sensor.File{{Path: payload, SHA256: "bb"}}

	r, err := g.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Change.Kind != baseline.NewDownload {
		t.Fatalf("expected one download finding, got %+v", r.Findings)
	}
	id := r.Findings[0].ID
	if _, err := g.Act(id, detect.Kill); err == nil {
		t.Fatal("kill is not offered for downloads")
	}
	if _, err := g.Act(id, detect.Quarantine); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(payload); !os.IsNotExist(err) {
		t.Fatal("payload should be quarantined")
	}
	if left, _ := g.Dir.LoadReport(); len(left.Findings) != 0 {
		t.Fatal("handled finding should leave the report")
	}
}

func TestTrustSilencesFinding(t *testing.T) {
	g, _ := Open(state.Dir(t.TempDir()))
	snap := sensor.Snapshot{TakenAt: time.Now()}
	g.Collect = func(sensor.Options) sensor.Snapshot { return snap }
	for i := 0; i < baseline.LearningScans; i++ {
		g.Scan()
	}
	snap.Listeners = []sensor.Listener{{Addr: "0.0.0.0", Port: 8443, PID: 5, Exe: "/usr/bin/app"}}
	r, _ := g.Scan()
	if len(r.Findings) != 1 {
		t.Fatalf("expected the new listener, got %+v", r.Findings)
	}
	if _, err := g.Act(r.Findings[0].ID, detect.Trust); err != nil {
		t.Fatal(err)
	}
	if r, _ := g.Scan(); len(r.Findings) != 0 {
		t.Fatalf("trusted listener must stay quiet, got %+v", r.Findings)
	}
}

func TestActOnClosedAlert(t *testing.T) {
	g, _ := Open(state.Dir(t.TempDir()))
	snap := sensor.Snapshot{TakenAt: time.Now()}
	g.Collect = func(sensor.Options) sensor.Snapshot { return snap }
	for i := 0; i < baseline.LearningScans; i++ {
		g.Scan()
	}
	snap.Listeners = []sensor.Listener{{Addr: "0.0.0.0", Port: 8443, PID: 5, Exe: "/usr/bin/app"}}
	r, _ := g.Scan()
	if len(r.Findings) != 1 {
		t.Fatalf("expected the new listener, got %+v", r.Findings)
	}
	id := r.Findings[0].ID
	snap.Listeners = nil // the alert closes before the user taps
	g.Scan()
	if _, err := g.Act(id, detect.Trust); err != nil {
		t.Fatalf("a recently closed alert must still be actionable: %v", err)
	}
}
