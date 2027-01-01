package bait

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

func plant(t *testing.T) (Set, string, []Planted) {
	t.Helper()
	home := t.TempDir()
	s := Set{Index: filepath.Join(t.TempDir(), "bait.json")}
	ps, err := s.Plant(home)
	if err != nil {
		t.Fatal(err)
	}
	return s, home, ps
}

func TestPlantAndRemove(t *testing.T) {
	home := t.TempDir()
	mine := filepath.Join(home, ".env.backup")
	os.WriteFile(mine, []byte("REAL=1"), 0o600)
	s := Set{Index: filepath.Join(t.TempDir(), "bait.json")}
	ps, err := s.Plant(home)
	if err != nil || len(ps) != 3 {
		t.Fatalf("want 3 files next to the existing one, got %d %v", len(ps), err)
	}
	if b, _ := os.ReadFile(mine); string(b) != "REAL=1" {
		t.Fatal("an existing file was overwritten")
	}
	again, _ := s.Plant(home)
	if len(again) != 3 || again[0] != ps[0] {
		t.Fatal("planting twice must keep the same files")
	}
	os.WriteFile(ps[0].Path, []byte("the user wrote something here"), 0o600)
	kept, err := s.Remove()
	if err != nil || len(kept) != 1 || kept[0] != ps[0].Path {
		t.Fatalf("changed files stay: %v %v", kept, err)
	}
	for _, p := range ps[1:] {
		if _, err := os.Stat(p.Path); err == nil {
			t.Fatal("bait left behind:", p.Path)
		}
	}
	if _, err := os.Stat(mine); err != nil {
		t.Fatal("the user's own file was removed")
	}
	if left, _ := s.Load(); len(left) != 0 {
		t.Fatal("bait should be off")
	}
}

func TestContentsAreUseless(t *testing.T) {
	for i := 0; i < 200; i++ {
		phrase := strings.Fields(strings.SplitN(seedPhrase(), "\n\n", 2)[1])
		found := 0
		for _, p := range phrase {
			for _, w := range notInWordlist {
				if p == w {
					found++
				}
			}
		}
		if len(phrase) != 12 || found != 1 {
			t.Fatalf("phrase must be invalid: %v", phrase)
		}
		key := strings.TrimSpace(strings.SplitN(dotenv(), "PRIVATE_KEY=0x", 2)[1])
		if len(key) != 63 {
			t.Fatal("the key must be too short to use")
		}
	}
}

func next(t *testing.T, c <-chan Touch) Touch {
	t.Helper()
	select {
	case x := <-c:
		return x
	case <-time.After(8 * time.Second):
		t.Fatal("no touch reported")
		return Touch{}
	}
}

func TestWatchSeesTheProgram(t *testing.T) {
	if runtime.GOOS == "linux" {
		alone(t)
	}
	_, _, ps := plant(t)
	stop := make(chan struct{})
	defer close(stop)
	c, err := Watch([]string{ps[0].Path, ps[1].Path}, stop)
	if err != nil {
		t.Skip("not possible on this system:", err)
	}
	if runtime.GOOS != "linux" {
		os.ReadFile(ps[0].Path)
		if got := next(t, c); got.Path != ps[0].Path || got.PID != 0 {
			t.Fatalf("got %+v", got)
		}
		return
	}
	for round := 0; round < 3; round++ { // it must keep working after a catch
		for _, p := range ps[:2] {
			start := time.Now()
			cmd := exec.Command("cat", p.Path)
			out, err := cmd.Output()
			if err != nil || len(out) == 0 {
				t.Fatal("the other program must still be able to read", err)
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("the other program was held up for %s", d)
			}
			got := next(t, c)
			if got.Path != p.Path || int(got.PID) != cmd.Process.Pid || filepath.Base(got.Exe) == "" || got.Started == 0 || len(got.Parents) == 0 {
				t.Fatalf("wrong program: pid %d exe %q, want pid %d", got.PID, got.Exe, cmd.Process.Pid)
			}
		}
		time.Sleep(1200 * time.Millisecond) // both files armed again
	}
	select {
	case x, ok := <-c:
		t.Fatalf("unexpected touch %+v %v", x, ok)
	default:
	}
}

func TestWatchTellsTwoProgramsApart(t *testing.T) {
	if runtime.GOOS == "linux" {
		alone(t)
	}
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	_, _, ps := plant(t)
	stop := make(chan struct{})
	defer close(stop)
	c, err := Watch([]string{ps[0].Path, ps[1].Path}, stop)
	if err != nil {
		t.Skip(err)
	}
	want := map[string]int{}
	var cmds []*exec.Cmd
	for _, p := range ps[:2] {
		cmd := exec.Command("cat", p.Path)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		want[p.Path] = cmd.Process.Pid
		cmds = append(cmds, cmd)
	}
	for range cmds {
		if got := next(t, c); want[got.Path] != int(got.PID) {
			t.Fatalf("%s: got pid %d, want %d", got.Path, got.PID, want[got.Path])
		}
	}
	for _, cmd := range cmds {
		cmd.Wait()
	}
}
