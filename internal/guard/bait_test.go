package guard

import (
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/bait"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/sensor"
	"github.com/hernalfelix/mamochi/internal/state"
)

// alone keeps tests of other packages from watching bait at the same time:
// two watchers on one computer can mix up each other's paused programs.
func alone(t *testing.T) {
	for i := 0; i < 600; i++ {
		l, err := net.Listen("unix", "@mamochi-bait-test")
		if err == nil {
			t.Cleanup(func() { l.Close() })
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("another bait test is stuck")
}

func TestBaitEndToEnd(t *testing.T) {
	if runtime.GOOS == "linux" {
		alone(t)
	}
	if runtime.GOOS != "linux" {
		t.Skip("naming the program works on Linux only")
	}
	g, err := Open(state.Dir(filepath.Join(t.TempDir(), "state")))
	if err != nil {
		t.Fatal(err)
	}
	g.Collect = func(sensor.Options) sensor.Snapshot { return sensor.Snapshot{TakenAt: time.Now()} }
	g.Rootkit = func() []detect.Finding { return nil }
	if _, err := g.Scan(); err != nil {
		t.Fatal(err)
	}
	w := g.NewBaitWatch()
	if w.Sync() || w.Touches() != nil {
		t.Fatal("bait is off until the user turns it on")
	}
	ps, err := g.BaitSet().Plant(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !w.Sync() || w.Files != len(ps) {
		t.Skip("leases not available here:", w.Err)
	}
	// A program that keeps the bait open until it is stopped.
	cmd := exec.Command("tail", "-f", ps[0].Path, ps[1].Path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var f detect.Finding
	for i := 0; i < 2; i++ {
		select {
		case x := <-w.Touches():
			got, alert := g.BaitTouched(x)
			if !alert {
				t.Fatalf("touch %d should alert: %+v", i, got)
			}
			f = got
		case <-time.After(8 * time.Second):
			t.Fatal("no touch")
		}
	}
	if f.Severity != detect.Critical {
		t.Fatal("going through several bait files is critical")
	}
	r, err := g.Scan() // still learning: bait counts anyway, and survives a scan
	if err != nil || len(r.Findings) != 1 || r.Findings[0].ID != f.ID {
		t.Fatalf("%v %+v", err, r.Findings)
	}
	if _, err := g.Act(f.ID, detect.Kill); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the program should be stopped")
	}
	if r, _ = g.Scan(); len(r.Findings) != 0 {
		t.Fatal("a handled finding must not come back")
	}

	// Trust sticks, and a finished program cannot be stopped by accident.
	late := bait.Touch{Path: ps[0].Path, At: time.Now(), PID: 1, Started: 1, Exe: "/usr/bin/cat"}
	f, _ = g.BaitTouched(late)
	if _, err := g.Act(f.ID, detect.Kill); err == nil {
		t.Fatal("a reused PID must not be stopped")
	}
	if _, err := g.Act(f.ID, detect.Trust); err != nil {
		t.Fatal(err)
	}
	if _, alert := g.BaitTouched(late); alert {
		t.Fatal("trusted programs stay quiet")
	}
	if _, err := g.BaitSet().Remove(); err != nil {
		t.Fatal(err)
	}
	if !w.Sync() || w.Touches() != nil {
		t.Fatal("turning bait off stops the watcher")
	}
}
