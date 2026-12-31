package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/state"
)

// signalResend is how often the same signal is reported again, so the hub
// can keep counting how many devices still see it.
const signalResend = 7 * 24 * time.Hour

// SignalsOf turns findings into scrubbed signals for the collective AI.
// Low-severity findings and exploited-software reminders are left out.
func SignalsOf(fs []detect.Finding, sc *collective.Scrubber) []collective.Signal {
	var out []collective.Signal
	for _, f := range fs {
		if f.Severity < detect.Medium || f.Category == string(detect.ExploitedSoftware) {
			continue
		}
		prog := f.Path
		if p := f.Change.Process; p != nil && p.Exe != "" {
			prog = p.Exe
		}
		out = append(out, sc.Scrub(collective.Signal{
			Kind: string(f.Change.Kind), Category: f.Category, Severity: f.Severity.String(),
			Title: f.Title, Why: f.Why, Program: prog, SHA256: f.SHA256, OS: runtime.GOOS,
		}))
	}
	return out
}

// ShareSignals sends new signals to the hub, if the user shares with the
// collective. Each signal goes once a week at most.
func (g *Guard) ShareSignals(r state.Report) (int, error) {
	if !g.Config.ShareSightings || g.Config.HubURL == "" || g.Intel == nil {
		return 0, nil
	}
	if g.scrubber == nil {
		g.scrubber = collective.NewScrubber()
	}
	path := filepath.Join(string(g.Dir), "signals-sent.json")
	sent := map[string]time.Time{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &sent)
	}
	now := time.Now()
	var fresh []collective.Signal
	for _, s := range SignalsOf(r.Findings, g.scrubber) {
		fp := s.Fingerprint()
		if at, ok := sent[fp]; ok && now.Sub(at) < signalResend {
			continue
		}
		fresh = append(fresh, s)
		if len(fresh) == collective.MaxSignalsPerBatch {
			break
		}
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	if _, err := g.Intel.SendSignals(fresh); err != nil {
		return 0, err
	}
	for fp, at := range sent {
		if now.Sub(at) > 4*signalResend {
			delete(sent, fp)
		}
	}
	for _, s := range fresh {
		sent[s.Fingerprint()] = now
	}
	b, _ := json.Marshal(sent)
	_ = os.WriteFile(path, b, 0o600)
	return len(fresh), nil
}
