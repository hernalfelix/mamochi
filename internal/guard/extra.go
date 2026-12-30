package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/scan"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

func isSnapshotKind(k baseline.Kind) bool {
	switch k {
	case baseline.NetworkIOC, baseline.AIShell, baseline.ShellBurst, baseline.CredentialRead,
		baseline.Miner, baseline.ReverseShell, baseline.MalwareFile:
		return true
	}
	return false
}

func sortFindings(fs []detect.Finding) {
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity })
}

// enrich runs the antivirus on files behind new findings and checks where
// downloads came from.
func (g *Guard) enrich(fs []detect.Finding) {
	for i := range fs {
		f := &fs[i]
		switch f.Change.Kind {
		case baseline.NewDownload, baseline.NewFile, baseline.NewProgram, baseline.ChangedProgram:
		default:
			continue
		}
		path := f.Path
		if path == "" || strings.HasSuffix(path, " (deleted)") {
			continue
		}
		if res, err := scan.File(path, g.Intel, scan.Options{}); err == nil {
			for _, h := range res.Hits {
				if strings.HasPrefix(h.Rule, "intel:") && containsWhy(f.Why, h.Why) {
					continue
				}
				raise(f, h.Severity, h.Why+" ("+h.Rule+")")
				if f.Category == "" {
					f.Category = h.Category
				}
			}
		}
		if f.Change.Kind == baseline.NewDownload && f.Change.File != nil && f.Change.File.Origin != "" && g.Config.HubURL != "" {
			if m, bad, err := g.Intel.CheckURL(f.Change.File.Origin); err == nil && bad {
				raise(f, detect.Critical, "It was downloaded from "+m.Hash+", which "+m.Source+" lists as "+m.Detail+".")
				f.Category = string(detect.ThreatIntelHit)
			}
		}
	}
}

func containsWhy(ws []string, w string) bool {
	for _, x := range ws {
		if x == w {
			return true
		}
	}
	return false
}

func raise(f *detect.Finding, s detect.Severity, why string) {
	if s > f.Severity {
		f.Severity = s
	}
	f.Why = append(f.Why, why)
}

// ScanFiles runs a full antivirus scan over roots and keeps what it found
// as findings until the user deals with them.
func (g *Guard) ScanFiles(roots []string, progress scan.Progress) ([]detect.Finding, int, error) {
	if len(roots) == 0 {
		roots = scan.DefaultRoots()
	}
	for i, r := range roots {
		if abs, err := filepath.Abs(r); err == nil {
			roots[i] = abs
		}
	}
	results, n := scan.Tree(roots, g.Intel, scan.Options{}, progress)
	b, err := baseline.Load(g.Dir.Baseline())
	if err != nil {
		return nil, n, err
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
		return out, n, err
	}
	// Show them right away in the report.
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
	return out, n, nil
}

// MalwareFinding turns an antivirus result into a finding.
func MalwareFinding(r scan.Result) detect.Finding {
	w := r.Worst()
	f := detect.Finding{
		Severity: w.Severity,
		Title:    "Malicious file: " + filepath.Base(r.Path),
		Path:     r.Path,
		SHA256:   r.SHA256,
		Category: w.Category,
		Actions:  []detect.Action{detect.Trust, detect.Quarantine},
	}
	if w.Severity < detect.Medium {
		f.Title = "Suspicious file: " + filepath.Base(r.Path)
	}
	for _, h := range r.Hits {
		f.Why = append(f.Why, h.Why+" ("+h.Rule+")")
	}
	f.Change = baseline.Change{Kind: baseline.MalwareFile, Key: r.Path + "|" + r.SHA256, File: &sensor.File{Path: r.Path, SHA256: r.SHA256, Size: r.Size}}
	f.ID = findingKey(f.Change)
	return f
}

func findingKey(c baseline.Change) string {
	return detect.Analyze([]baseline.Change{{Kind: c.Kind, Key: c.Key}}, nil)[0].ID
}

func (g *Guard) malwarePath() string { return filepath.Join(string(g.Dir), "malware.json") }

func (g *Guard) loadMalware() map[string]detect.Finding {
	m := map[string]detect.Finding{}
	if b, err := os.ReadFile(g.malwarePath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (g *Guard) saveMalware(m map[string]detect.Finding) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(string(g.Dir), 0o700); err != nil {
		return err
	}
	return os.WriteFile(g.malwarePath(), b, 0o600)
}

func (g *Guard) forgetMalware(id string) {
	m := g.loadMalware()
	if _, ok := m[id]; ok {
		delete(m, id)
		_ = g.saveMalware(m)
	}
}

// malwareFindings returns stored antivirus findings whose files still exist.
func (g *Guard) malwareFindings(b *baseline.Baseline) []detect.Finding {
	m := g.loadMalware()
	var out []detect.Finding
	changed := false
	for id, f := range m {
		if _, err := os.Stat(f.Path); err != nil {
			delete(m, id)
			changed = true
			continue
		}
		if _, ok := b.Trusted[id]; ok {
			continue
		}
		out = append(out, f)
	}
	if changed {
		_ = g.saveMalware(m)
	}
	return out
}

// Protect adds a folder to file integrity monitoring and learns its current
// contents, so only later changes are reported.
func (g *Guard) Protect(dir string) (int, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return 0, err
	}
	if !st.IsDir() {
		return 0, errors.New("not a folder: " + abs)
	}
	for _, d := range g.Config.ProtectedDirs {
		if d == abs {
			return 0, fmt.Errorf("%s is already protected", abs)
		}
	}
	b, err := baseline.Load(g.Dir.Baseline())
	if err != nil {
		return 0, err
	}
	snap := sensor.Collect(sensor.Options{ProtectedDirs: []string{abs}, SkipAIEgress: true, SkipExtras: true, SkipOpenFiles: true})
	for _, f := range snap.Files {
		b.Files[f.Path] = f.SHA256
	}
	if err := b.Save(g.Dir.Baseline()); err != nil {
		return 0, err
	}
	g.Config.ProtectedDirs = append(g.Config.ProtectedDirs, abs)
	g.Options.ProtectedDirs = g.Config.ProtectedDirs
	return len(snap.Files), g.Dir.SaveConfig(g.Config)
}

// Unprotect removes a folder from file integrity monitoring.
func (g *Guard) Unprotect(dir string) error {
	abs, _ := filepath.Abs(dir)
	keep := g.Config.ProtectedDirs[:0]
	found := false
	for _, d := range g.Config.ProtectedDirs {
		if d == abs {
			found = true
			continue
		}
		keep = append(keep, d)
	}
	if !found {
		return fmt.Errorf("%s is not protected", abs)
	}
	g.Config.ProtectedDirs = keep
	g.Options.ProtectedDirs = keep
	if b, err := baseline.Load(g.Dir.Baseline()); err == nil {
		b.Forget(abs)
		_ = b.Save(g.Dir.Baseline())
	}
	return g.Dir.SaveConfig(g.Config)
}
