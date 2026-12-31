package guard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/scan"
)

// Realtime watches download folders between full scans and runs the
// antivirus on each new file as soon as it has finished downloading, so a
// malicious download is reported within seconds instead of at the next scan.
type Realtime struct {
	Dirs []string
	g    *Guard
	// seen maps a path to the size and time it was first noticed; scanned
	// files keep a size of -1.
	seen    map[string]rtFile
	started bool
}

type rtFile struct {
	size  int64
	mod   time.Time
	since time.Time
}

// partial are extensions browsers use while a download is still running.
var partial = map[string]bool{".crdownload": true, ".part": true, ".download": true, ".partial": true, ".tmp": true, ".opdownload": true}

// NewRealtime watches the user's Downloads and Desktop folders.
func (g *Guard) NewRealtime() *Realtime {
	home, _ := os.UserHomeDir()
	dirs := []string{filepath.Join(home, "Downloads"), filepath.Join(home, "Desktop")}
	if runtime.GOOS == "windows" {
		if p := os.Getenv("USERPROFILE"); p != "" {
			dirs = []string{filepath.Join(p, "Downloads"), filepath.Join(p, "Desktop")}
		}
	}
	return &Realtime{Dirs: dirs, g: g, seen: map[string]rtFile{}}
}

// Poll checks the folders once and returns findings for new malicious files.
// The first call only records what is already there.
func (rt *Realtime) Poll(now time.Time) []detect.Finding {
	var ready []string
	present := map[string]bool{}
	for _, dir := range rt.Dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") || partial[strings.ToLower(filepath.Ext(e.Name()))] {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			present[p] = true
			old, known := rt.seen[p]
			switch {
			case !rt.started:
				rt.seen[p] = rtFile{size: -1, mod: info.ModTime()}
			case !known:
				rt.seen[p] = rtFile{size: info.Size(), mod: info.ModTime(), since: now}
			case old.size == -1:
				if !info.ModTime().Equal(old.mod) { // replaced or rewritten
					rt.seen[p] = rtFile{size: info.Size(), mod: info.ModTime(), since: now}
				}
			case old.size == info.Size() && info.ModTime().Equal(old.mod) && now.Sub(old.since) >= time.Second:
				ready = append(ready, p) // stopped growing: the download is done
				rt.seen[p] = rtFile{size: -1, mod: info.ModTime()}
			default:
				rt.seen[p] = rtFile{size: info.Size(), mod: info.ModTime(), since: now}
			}
		}
	}
	for p := range rt.seen {
		if !present[p] {
			delete(rt.seen, p)
		}
	}
	rt.started = true
	if len(ready) == 0 {
		return nil
	}
	var results []scan.Result
	for _, p := range ready {
		if r, err := scan.File(p, rt.g.Intel, scan.Options{}); err == nil && len(r.Hits) > 0 {
			results = append(results, r)
		}
	}
	if len(results) == 0 {
		return nil
	}
	fs, _ := rt.g.addMalware(results)
	return fs
}

// addMalware stores antivirus results as findings and adds them to the
// latest report so the next heartbeat alerts about them.
func (g *Guard) addMalware(results []scan.Result) ([]detect.Finding, error) {
	b, err := loadBaseline(g)
	if err != nil {
		return nil, err
	}
	stored := g.loadMalware()
	var out []detect.Finding
	for _, r := range results {
		f := MalwareFinding(r)
		if _, ok := b.Trusted[f.ID]; ok {
			continue
		}
		stored[f.ID] = f
		out = append(out, f)
	}
	if err := g.saveMalware(stored); err != nil {
		return out, err
	}
	rep, _ := g.Dir.LoadReport()
	have := map[string]bool{}
	for _, f := range rep.Findings {
		have[f.ID] = true
	}
	for _, f := range out {
		if !have[f.ID] {
			rep.Findings = append(rep.Findings, f)
		}
	}
	sortFindings(rep.Findings)
	if !rep.At.IsZero() {
		_ = g.Dir.SaveReport(rep)
	}
	return out, nil
}
