// Package guard ties Mamochi together: scan, learn, score, remember the
// findings, carry out the actions the user approves and share what it
// learned with the collective.
package guard

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/collective"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/respond"
	"github.com/hernalfelix/mamochi/internal/rootkit"
	"github.com/hernalfelix/mamochi/internal/sensor"
	"github.com/hernalfelix/mamochi/internal/software"
	"github.com/hernalfelix/mamochi/internal/state"
)

// Guard is one Mamochi.
type Guard struct {
	Dir     state.Dir
	Config  state.Config
	Intel   *collective.Client
	Options sensor.Options
	// Collect is replaceable in tests.
	Collect func(sensor.Options) sensor.Snapshot
	// Rootkit is replaceable in tests; nil uses rootkit.Check.
	Rootkit func() []detect.Finding

	rootkitAt    time.Time
	rootkitFound []detect.Finding

	// Software is replaceable in tests; nil uses software.Inventory.
	Software    func() []detect.Software
	softwareAt  time.Time
	softwareInv []detect.Software

	scrubber *collective.Scrubber

	// recent keeps findings for a day after they leave the scan, so a
	// button tapped on a short-lived alert (an attacker's connection that
	// already closed) still works.
	recentMu sync.Mutex
	recent   map[string]recentFinding
}

type recentFinding struct {
	f    detect.Finding
	seen time.Time
}

const recentFor = 24 * time.Hour

func (g *Guard) remember(fs []detect.Finding) {
	g.recentMu.Lock()
	defer g.recentMu.Unlock()
	if g.recent == nil {
		g.recent = map[string]recentFinding{}
	}
	now := time.Now()
	for _, f := range fs {
		g.recent[f.ID] = recentFinding{f, now}
	}
	for id, r := range g.recent {
		if now.Sub(r.seen) > recentFor || len(g.recent) > 500 {
			delete(g.recent, id)
		}
	}
}

func (g *Guard) recalled(id string) (detect.Finding, bool) {
	g.recentMu.Lock()
	defer g.recentMu.Unlock()
	r, ok := g.recent[id]
	return r.f, ok
}

// softwareEvery limits how often installed software is listed.
const softwareEvery = 6 * time.Hour

// exploitedFindings compares installed software with the exploited
// vulnerability catalog from the intel feed, locally.
func (g *Guard) exploitedFindings(trusted map[string]string) []detect.Finding {
	if g.Intel == nil {
		return nil
	}
	vulns := g.Intel.Vulns()
	if len(vulns) == 0 {
		return nil
	}
	if g.softwareAt.IsZero() || time.Since(g.softwareAt) >= softwareEvery {
		list := g.Software
		if list == nil {
			list = software.Inventory
		}
		g.softwareInv, g.softwareAt = list(), time.Now()
	}
	return detect.ExploitedFindings(g.softwareInv, vulns, time.Now(), trusted)
}

// rootkitEvery limits the (relatively costly) rootkit sweep.
const rootkitEvery = 15 * time.Minute

func (g *Guard) rootkitFindings(trusted map[string]string) []detect.Finding {
	if g.rootkitAt.IsZero() || time.Since(g.rootkitAt) >= rootkitEvery {
		check := g.Rootkit
		if check == nil {
			check = rootkit.Check
		}
		g.rootkitFound, g.rootkitAt = check(), time.Now()
	}
	var out []detect.Finding
	for _, f := range g.rootkitFound {
		if _, ok := trusted[f.ID]; !ok {
			out = append(out, f)
		}
	}
	return out
}

// Open loads settings and the collective cache.
func Open(dir state.Dir) (*Guard, error) {
	cfg, err := dir.LoadConfig()
	if err != nil {
		return nil, err
	}
	key, err := dir.Identity()
	if err != nil {
		return nil, err
	}
	opts := sensor.DefaultOptions()
	opts.WatchedFiles = append(opts.WatchedFiles, sensor.AIConfigFiles()...)
	opts.ProtectedDirs = cfg.ProtectedDirs
	client := collective.NewClient(cfg.HubURL, key, dir.Feed())
	client.LoadIntel(dir.Intel())
	return &Guard{
		Dir:     dir,
		Config:  cfg,
		Intel:   client,
		Options: opts,
		Collect: sensor.Collect,
	}, nil
}

// Scan runs one scan. During the learning phase it records what is normal
// and reports nothing. Afterwards it reports what changed, what is
// dangerous right now (known-bad connections, AI agents running shells,
// credential theft, miners) and files the antivirus flagged.
func (g *Guard) Scan() (state.Report, error) {
	b, err := baseline.Load(g.Dir.Baseline())
	if err != nil {
		return state.Report{}, err
	}
	snap := g.Collect(g.Options)
	r := state.Report{At: snap.TakenAt, Host: snap.Host, OS: snap.OS, Errors: snap.Errors}
	if g.Config.Name != "" {
		r.Host = g.Config.Name
	}
	r.Watched = map[string]int{
		"programs":  len(snap.Processes),
		"listeners": len(snap.Listeners),
		"autoruns":  len(snap.Autoruns),
		"files":     len(snap.Files),
		"downloads": len(snap.Downloads),
		"aiEgress":  len(snap.AIEgress),
	}
	if b.Learning() {
		b.Learn(snap)
		r.Learning = b.Learning()
	} else {
		r.Findings = detect.Analyze(withoutSelf(b.Diff(snap)), g.Intel)
		g.enrich(r.Findings)
		r.Findings = append(r.Findings, detect.Behavior(snap, g.Intel, b.Trusted)...)
		r.Findings = append(r.Findings, g.malwareFindings(b)...)
		r.Findings = append(r.Findings, g.rootkitFindings(b.Trusted)...)
		r.Findings = append(r.Findings, g.exploitedFindings(b.Trusted)...)
		b.Scans++
	}
	// Bait counts while learning too: nothing normal opens it.
	r.Findings = append(r.Findings, g.baitFindings(b.Trusted)...)
	sortFindings(r.Findings)
	g.remember(r.Findings)
	r.Watched["indicators"] = g.Intel.IntelSize()
	r.Watched["protectedDirs"] = len(g.Options.ProtectedDirs)
	r.Watched["conns"] = len(snap.Conns)
	r.Scans = b.Scans
	if err := b.Save(g.Dir.Baseline()); err != nil {
		return r, err
	}
	return r, g.Dir.SaveReport(r)
}

// withoutSelf drops changes caused by Mamochi's own executable, which
// changes on every upgrade.
func withoutSelf(cs []baseline.Change) []baseline.Change {
	self, err := os.Executable()
	if err != nil {
		return cs
	}
	out := cs[:0]
	for _, c := range cs {
		if c.Process != nil && c.Process.Exe == self {
			continue
		}
		if c.Listener != nil && c.Listener.Exe == self {
			continue
		}
		out = append(out, c)
	}
	return out
}

// Find returns a finding from the latest report by id.
func (g *Guard) Find(id string) (detect.Finding, error) {
	if f, ok := g.loadMalware()[id]; ok {
		return f, nil
	}
	if h, ok := g.loadBaitHits()[id]; ok {
		return h.Finding, nil
	}
	r, err := g.Dir.LoadReport()
	if err != nil {
		return detect.Finding{}, fmt.Errorf("no scan yet: %w", err)
	}
	for _, f := range r.Findings {
		if f.ID == id {
			return f, nil
		}
	}
	if f, ok := g.recalled(id); ok {
		return f, nil
	}
	return detect.Finding{}, fmt.Errorf("that alert has expired; it is no longer in the scan")
}

// Act carries out an action on a finding and removes it from the report.
func (g *Guard) Act(id string, action detect.Action) (string, error) {
	f, err := g.Find(id)
	if err != nil {
		return "", err
	}
	allowed := false
	for _, a := range f.Actions {
		allowed = allowed || a == action
	}
	if !allowed {
		return "", fmt.Errorf("%s is not offered for this finding", action)
	}
	b, err := baseline.Load(g.Dir.Baseline())
	if err != nil {
		return "", err
	}
	vault := respond.Vault{Dir: g.Dir.Vault()}
	var msg string
	confirmedBad := false
	switch action {
	case detect.Trust:
		if isSnapshotKind(f.Change.Kind) {
			b.TrustID(f.ID, f.Title)
			g.forgetMalware(f.ID)
		} else {
			b.Trust(f.Change)
		}
		msg = "Trusted. Mamochi will treat this as normal from now on."
	case detect.Kill:
		if err := sameProcess(f); err != nil {
			return "", err
		}
		if err := respond.Kill(f.PID, f.Path); err != nil {
			return "", err
		}
		msg = fmt.Sprintf("Stopped process %d.", f.PID)
		confirmedBad = true
	case detect.Quarantine:
		rec, err := vault.Quarantine(f.Path, f.Title, string(f.Change.Kind))
		if err != nil {
			return "", err
		}
		msg = "Quarantined. Restore with: mamochi restore " + rec.ID
		confirmedBad = true
		g.forgetMalware(f.ID)
		if f.Change.Kind == baseline.NewDownload || f.Change.Kind == baseline.NewFile {
			b.Trust(f.Change) // gone from disk; nothing left to report
			delete(b.Files, f.Change.Key)
		}
	case detect.Disable:
		a := f.Change.Autorun
		if a == nil {
			return "", fmt.Errorf("finding has no startup entry")
		}
		rec, err := vault.Disable(a.Source, a.Name)
		if err != nil {
			return "", err
		}
		b.Trust(f.Change) // the entry is gone; do not report the removal
		delete(b.Autoruns, f.Change.Key)
		msg = "Startup entry disabled. Restore with: mamochi restore " + rec.ID
		confirmedBad = true
	case detect.Block:
		if f.Change.Conn == nil {
			return "", fmt.Errorf("finding has no address to block")
		}
		rec, err := vault.Block(f.Change.Conn.Remote, f.Title)
		if err != nil {
			return "", err
		}
		msg = "Blocked " + rec.Original + " in the firewall. Undo with: mamochi restore " + rec.ID
	case detect.Update:
		if f.Update == nil {
			return "", fmt.Errorf("nothing to update")
		}
		if msg, err = respond.Update(f.Update.Source, f.Update.ID); err != nil {
			return "", err
		}
		g.softwareAt = time.Time{} // re-read the inventory on the next scan
	default:
		return "", fmt.Errorf("%s needs a person: open %s and check it", action, f.Path)
	}
	if err := b.Save(g.Dir.Baseline()); err != nil {
		return "", err
	}
	g.forgetBaitHit(f.ID)
	if confirmedBad && f.SHA256 != "" && g.Config.HubURL != "" {
		if err := g.Intel.Push([]collective.Sighting{{SHA256: f.SHA256, Verdict: collective.Malicious, Kind: string(f.Change.Kind)}}); err == nil {
			msg += " Reported to the collective."
		}
	}
	r, err := g.Dir.LoadReport()
	if err != nil {
		return msg, nil
	}
	keep := r.Findings[:0]
	for _, x := range r.Findings {
		if x.ID != id {
			keep = append(keep, x)
		}
	}
	r.Findings = keep
	return msg, g.Dir.SaveReport(r)
}

// Share sends sightings of new hashes to the collective, if enabled.
func (g *Guard) Share(r state.Report) error {
	if !g.Config.ShareSightings || g.Config.HubURL == "" {
		return nil
	}
	var s []collective.Sighting
	for _, f := range r.Findings {
		if f.SHA256 != "" {
			s = append(s, collective.Sighting{SHA256: f.SHA256, Verdict: collective.Seen, Kind: string(f.Change.Kind)})
		}
	}
	return g.Intel.Push(s)
}

// Mood is how the Mochi feels about its host.
type Mood struct {
	Face  string `json:"face"`
	State string `json:"state"`
	Line  string `json:"line"`
	Level int    `json:"level"`
}

// MoodOf describes a report as the Mochi would.
func MoodOf(r state.Report) Mood {
	m := Mood{Level: 1 + r.Scans/50}
	top := detect.Info
	for _, f := range r.Findings {
		if f.Severity > top {
			top = f.Severity
		}
	}
	switch {
	case top >= detect.High:
		m.Face, m.State, m.Line = "(=`ω´=)", "fighting", fmt.Sprintf("I found %d thing(s) that need you now.", count(r.Findings, detect.High))
	case r.Learning:
		m.Face, m.State, m.Line = "(=^･ω･^=)", "learning", "Getting to know this device. I will speak up once I know what normal looks like."
	case len(r.Findings) == 0:
		m.Face, m.State, m.Line = "(=^‿^=)", "calm", "All quiet. Nothing new since my last look."
	case top == detect.Medium:
		m.Face, m.State, m.Line = "(=･ω･=)?", "alert", "Something changed. Please take a look."
	default:
		m.Face, m.State, m.Line = "(=^･^=)", "curious", "A few new things showed up. Nothing worrying."
	}
	return m
}

func count(fs []detect.Finding, min detect.Severity) int {
	n := 0
	for _, f := range fs {
		if f.Severity >= min {
			n++
		}
	}
	return n
}

// Since formats how long ago t was.
func Since(t time.Time) string {
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
}

// Heartbeat summarises the latest report for the hub. Personal details
// (host name, titles, reasons, paths) are only included when linked is true,
// meaning the user connected this device to their Telegram chat.
func (g *Guard) Heartbeat(r state.Report, version string, linked bool, results []collective.CommandResult) collective.Heartbeat {
	m := MoodOf(r)
	h := collective.Heartbeat{
		Version: version, OS: r.OS, Mood: m.State, Face: m.Face, Learning: r.Learning,
		Scans: r.Scans, Watched: r.Watched, ScanAt: r.At, Results: results,
		Findings: make([]collective.FindingSummary, 0, len(r.Findings)),
	}
	if linked {
		h.Host = r.Host
	}
	for _, f := range r.Findings {
		s := collective.FindingSummary{ID: f.ID, Label: detect.Label(f), Severity: f.Severity.String()}
		if linked {
			s.Title, s.Why, s.Path, s.SHA256 = f.Title, f.Why, f.Path, f.SHA256
			for _, a := range f.Actions {
				s.Actions = append(s.Actions, string(a))
			}
		}
		h.Findings = append(h.Findings, s)
	}
	return h
}

// Run carries out commands chosen in Telegram.
func (g *Guard) Run(cmds []collective.Command) []collective.CommandResult {
	out := make([]collective.CommandResult, 0, len(cmds))
	for _, c := range cmds {
		msg, err := g.Act(c.FindingID, detect.Action(c.Action))
		if err != nil {
			out = append(out, collective.CommandResult{ID: c.ID, OK: false, Message: err.Error()})
			continue
		}
		out = append(out, collective.CommandResult{ID: c.ID, OK: true, Message: msg})
	}
	return out
}
