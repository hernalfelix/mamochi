package guard

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/hernalfelix/mamochi/internal/bait"
	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/shirou/gopsutil/v4/process"
)

// baitFor is how long a touched bait stays an open finding.
const baitFor = 24 * time.Hour

type baitHit struct {
	Finding detect.Finding       `json:"finding"`
	Files   map[string]time.Time `json:"files"`
	Last    time.Time            `json:"last"`
}

// BaitSet is this device's list of planted bait files.
func (g *Guard) BaitSet() bait.Set { return bait.Set{Index: filepath.Join(string(g.Dir), "bait.json")} }

func (g *Guard) baitHitsPath() string { return filepath.Join(string(g.Dir), "bait-hits.json") }

func (g *Guard) loadBaitHits() map[string]baitHit {
	m := map[string]baitHit{}
	if b, err := os.ReadFile(g.baitHitsPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (g *Guard) saveBaitHits(m map[string]baitHit) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(g.baitHitsPath(), b, 0o600)
}

func (g *Guard) forgetBaitHit(id string) {
	m := g.loadBaitHits()
	if _, ok := m[id]; ok {
		delete(m, id)
		_ = g.saveBaitHits(m)
	}
}

func (g *Guard) baitFindings(trusted map[string]string) []detect.Finding {
	var out []detect.Finding
	for id, h := range g.loadBaitHits() {
		if _, ok := trusted[id]; !ok && time.Since(h.Last) < baitFor {
			out = append(out, h.Finding)
		}
	}
	return out
}

// BaitTouched records a program opening a bait file and adds the finding to
// the latest report, so the next heartbeat alerts about it. It returns false
// when there is nothing to tell the user.
func (g *Guard) BaitTouched(t bait.Touch) (detect.Finding, bool) {
	if self, err := os.Executable(); err == nil && t.Exe == self {
		return detect.Finding{}, false // our own antivirus scan
	}
	planted := false
	ps, _ := g.BaitSet().Load()
	for _, p := range ps {
		planted = planted || p.Path == t.Path
	}
	if !planted {
		return detect.Finding{}, false // bait was just turned off
	}
	f, ok := detect.BaitFinding(t)
	if !ok {
		return f, false
	}
	b, err := loadBaseline(g)
	if err != nil {
		return f, false
	}
	if _, ok := b.Trusted[f.ID]; ok {
		return f, false
	}
	hits := g.loadBaitHits()
	for id, h := range hits {
		if time.Since(h.Last) >= baitFor {
			delete(hits, id)
		}
	}
	old, known := hits[f.ID]
	files := map[string]time.Time{}
	for p, at := range old.Files {
		files[p] = at
	}
	files[t.Path] = t.At
	if len(files) > 1 && t.PID != 0 {
		f.Severity = detect.Critical
		f.Why = append(f.Why, "It went through several bait files, the way a stealer searches a computer.")
	}
	hits[f.ID] = baitHit{Finding: f, Files: files, Last: t.At}
	_ = g.saveBaitHits(hits)

	r, _ := g.Dir.LoadReport()
	replaced := false
	for i := range r.Findings {
		if r.Findings[i].ID == f.ID {
			r.Findings[i], replaced = f, true
		}
	}
	if !replaced {
		r.Findings = append(r.Findings, f)
	}
	sortFindings(r.Findings)
	g.remember([]detect.Finding{f})
	if !r.At.IsZero() {
		_ = g.Dir.SaveReport(r)
	}
	return f, !known || old.Finding.Severity != f.Severity
}

// sameProcess makes sure a PID still belongs to the program that was caught.
// System tools like python run many times, so the path alone is not enough.
func sameProcess(f detect.Finding) error {
	if f.Change.Kind != baseline.BaitTouched {
		return nil
	}
	p, err := process.NewProcess(f.PID)
	if err == nil {
		if at, err := p.CreateTime(); err == nil && at == f.Started {
			return nil
		}
	}
	return errors.New("that program has already finished, so there is nothing left to stop. Check what started it, and trust it only if it was you")
}

// BaitWatch follows the bait files while Mamochi runs, and picks up
// "mamochi bait on" and "off" without a restart.
type BaitWatch struct {
	g       *Guard
	stop    chan struct{}
	touches <-chan bait.Touch
	index   time.Time
	Err     error // why watching is not possible, if it is not
	Files   int
}

// NewBaitWatch prepares a watcher; call Sync to start it.
func (g *Guard) NewBaitWatch() *BaitWatch { return &BaitWatch{g: g} }

// Touches delivers bait touches. It is nil (never ready) while bait is off.
func (w *BaitWatch) Touches() <-chan bait.Touch { return w.touches }

// Ended tells the watcher its channel was closed.
func (w *BaitWatch) Ended() { w.touches = nil }

// Sync starts, restarts or stops watching when the list of files changed.
// It returns true if something changed.
func (w *BaitWatch) Sync() bool {
	var at time.Time
	if st, err := os.Stat(w.g.BaitSet().Index); err == nil {
		at = st.ModTime()
	}
	if at.Equal(w.index) {
		return false
	}
	w.index = at
	if w.stop != nil {
		close(w.stop)
		w.stop, w.touches = nil, nil
	}
	w.Files, w.Err = 0, nil
	ps, err := w.g.BaitSet().Load()
	if err != nil || len(ps) == 0 {
		w.Err = err
		return true
	}
	paths := make([]string, len(ps))
	for i, p := range ps {
		paths[i] = p.Path
	}
	stop := make(chan struct{})
	if w.touches, w.Err = bait.Watch(paths, stop); w.Err == nil {
		w.stop, w.Files = stop, len(paths)
	}
	return true
}
