// Package baseline remembers what is normal for one device and reports
// what changed since. Mamochi learns during its first scans, then every
// later snapshot is compared against what it has learned. Anything the user
// marks as trusted is folded back into the baseline.
package baseline

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/sensor"
)

// Kind names a type of change.
type Kind string

const (
	NewProgram     Kind = "new-program"
	ChangedProgram Kind = "changed-program"
	NewListener    Kind = "new-listener"
	NewAutorun     Kind = "new-autorun"
	ChangedAutorun Kind = "changed-autorun"
	ChangedFile    Kind = "changed-file"
	NewDownload    Kind = "new-download"
	NewAIEgress    Kind = "new-ai-egress"
	NewFile        Kind = "new-file"
	DeletedFile    Kind = "deleted-file"

	// Kinds found by looking at a whole snapshot rather than a diff.
	NetworkIOC        Kind = "network-ioc"
	AIShell           Kind = "ai-shell"
	ShellBurst        Kind = "shell-burst"
	CredentialRead    Kind = "credential-access"
	Miner             Kind = "crypto-miner"
	ReverseShell      Kind = "reverse-shell"
	MalwareFile       Kind = "malware-file"
	HackTool          Kind = "ai-hack-framework"
	AIAttack          Kind = "ai-attack-tool"
	Rootkit           Kind = "rootkit"
	ExploitedSoftware Kind = "exploited-software"
	BaitTouched       Kind = "bait-touched"
)

// Change is one difference between the baseline and a snapshot.
type Change struct {
	Kind     Kind             `json:"kind"`
	Key      string           `json:"key"`
	Process  *sensor.Process  `json:"process,omitempty"`
	Listener *sensor.Listener `json:"listener,omitempty"`
	Autorun  *sensor.Autorun  `json:"autorun,omitempty"`
	File     *sensor.File     `json:"file,omitempty"`
	Egress   *sensor.Egress   `json:"egress,omitempty"`
	Before   string           `json:"before,omitempty"`
	// KnownProgram is set when the program behind the change is already
	// part of the baseline.
	KnownProgram bool `json:"knownProgram,omitempty"`
	// Conn is the connection behind a network finding.
	Conn *sensor.Conn `json:"conn,omitempty"`
	// Detail carries extra context for snapshot-level findings.
	Detail string `json:"detail,omitempty"`
}

// Baseline is the learned state of a device.
type Baseline struct {
	Version   int               `json:"version"`
	Learned   time.Time         `json:"learned"`
	Scans     int               `json:"scans"`
	Programs  map[string]string `json:"programs"`  // exe path -> sha256
	Listeners map[string]string `json:"listeners"` // addr:port -> exe
	Autoruns  map[string]string `json:"autoruns"`  // source|name -> command
	Files     map[string]string `json:"files"`     // path -> sha256
	Downloads map[string]string `json:"downloads"` // path -> sha256
	AIEgress  map[string]string `json:"aiEgress"`  // exe|service -> remote
	// Trusted holds snapshot-level findings the user accepted, by id.
	Trusted map[string]string `json:"trusted,omitempty"`
}

// LearningScans is how many scans Mamochi spends learning before it reports.
const LearningScans = 3

// New returns an empty baseline.
func New() *Baseline {
	return &Baseline{
		Version:   1,
		Programs:  map[string]string{},
		Listeners: map[string]string{},
		Autoruns:  map[string]string{},
		Files:     map[string]string{},
		Downloads: map[string]string{},
		AIEgress:  map[string]string{},
		Trusted:   map[string]string{},
	}
}

// Learning reports whether the baseline is still in its learning phase.
func (b *Baseline) Learning() bool { return b.Scans < LearningScans }

// EphemeralPort is where OS-assigned ports start on most systems. Listeners
// above it are keyed by program instead of port, because the port changes
// on every start.
const EphemeralPort = 32768

// ListenerKey identifies a listener independent of its PID.
func ListenerKey(l sensor.Listener) string {
	if l.Port >= EphemeralPort {
		return l.Addr + ":ephemeral:" + l.Exe
	}
	return l.Addr + ":" + uitoa(l.Port)
}

// EgressKey identifies a program talking to an AI service.
func EgressKey(e sensor.Egress) string { return e.Exe + "|" + e.Service }

// AutorunKey identifies an autostart entry. Sources that hold many entries
// (a crontab) include the command, so each line is its own entry.
func AutorunKey(a sensor.Autorun) string {
	if a.Kind == "cron" {
		return a.Source + "|" + a.Command
	}
	return a.Source + "|" + a.Name
}

// Diff returns what in s is not in the baseline. It does not modify b.
func (b *Baseline) Diff(s sensor.Snapshot) []Change {
	var out []Change
	seenExe := map[string]bool{}
	for i := range s.Processes {
		p := s.Processes[i]
		if p.Exe == "" || seenExe[p.Exe] {
			continue
		}
		seenExe[p.Exe] = true
		known, ok := b.Programs[p.Exe]
		switch {
		case !ok:
			out = append(out, Change{Kind: NewProgram, Key: p.Exe, Process: &p})
		case p.SHA256 != "" && known != "" && known != p.SHA256:
			out = append(out, Change{Kind: ChangedProgram, Key: p.Exe, Process: &p, Before: known})
		}
	}
	for i := range s.Listeners {
		l := s.Listeners[i]
		if _, ok := b.Listeners[ListenerKey(l)]; !ok {
			_, known := b.Programs[l.Exe]
			out = append(out, Change{Kind: NewListener, Key: ListenerKey(l), Listener: &l, KnownProgram: known && l.Exe != ""})
		}
	}
	for i := range s.Autoruns {
		a := s.Autoruns[i]
		known, ok := b.Autoruns[AutorunKey(a)]
		switch {
		case !ok:
			out = append(out, Change{Kind: NewAutorun, Key: AutorunKey(a), Autorun: &a})
		case known != a.Command:
			out = append(out, Change{Kind: ChangedAutorun, Key: AutorunKey(a), Autorun: &a, Before: known})
		}
	}
	present := make(map[string]bool, len(s.Files))
	for i := range s.Files {
		f := s.Files[i]
		present[f.Path] = true
		known, ok := b.Files[f.Path]
		switch {
		case !ok:
			out = append(out, Change{Kind: NewFile, Key: f.Path, File: &f})
		case known != f.SHA256 && f.SHA256 != "":
			out = append(out, Change{Kind: ChangedFile, Key: f.Path, File: &f, Before: known})
		}
	}
	for path, known := range b.Files {
		if !present[path] && known != deletedMark {
			out = append(out, Change{Kind: DeletedFile, Key: path, File: &sensor.File{Path: path}, Before: known})
		}
	}
	for i := range s.Downloads {
		f := s.Downloads[i]
		if known, ok := b.Downloads[f.Path]; !ok || known != f.SHA256 {
			out = append(out, Change{Kind: NewDownload, Key: f.Path, File: &f})
		}
	}
	for i := range s.AIEgress {
		e := s.AIEgress[i]
		if _, ok := b.AIEgress[EgressKey(e)]; !ok {
			out = append(out, Change{Kind: NewAIEgress, Key: EgressKey(e), Egress: &e})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// Learn folds a snapshot into the baseline. Files that appear for the first
// time are learned as they are; later changes to them are reported by Diff.
func (b *Baseline) Learn(s sensor.Snapshot) {
	for _, p := range s.Processes {
		if p.Exe != "" {
			b.Programs[p.Exe] = p.SHA256
		}
	}
	for _, l := range s.Listeners {
		b.Listeners[ListenerKey(l)] = l.Exe
	}
	for _, a := range s.Autoruns {
		b.Autoruns[AutorunKey(a)] = a.Command
	}
	b.LearnFiles(s)
	for _, e := range s.AIEgress {
		b.AIEgress[EgressKey(e)] = e.Remote
	}
	for _, f := range s.Downloads {
		b.Downloads[f.Path] = f.SHA256
	}
	b.Scans++
	b.Learned = s.TakenAt
}

// LearnFiles records watched files that the baseline has not seen yet, so a
// newly created file is watched from then on without hiding later edits.
func (b *Baseline) LearnFiles(s sensor.Snapshot) {
	for _, f := range s.Files {
		if _, ok := b.Files[f.Path]; !ok {
			b.Files[f.Path] = f.SHA256
		}
	}
}

// deletedMark records a watched file the user accepted as deleted.
const deletedMark = "deleted"

// Forget drops watched files under prefix, for example when a protected
// folder is removed from the watch list.
func (b *Baseline) Forget(prefix string) int {
	n := 0
	for p := range b.Files {
		if p == prefix || strings.HasPrefix(p, strings.TrimRight(prefix, "/\\")+string(filepath.Separator)) {
			delete(b.Files, p)
			n++
		}
	}
	return n
}

// Trust accepts one change as normal.
func (b *Baseline) Trust(c Change) {
	switch c.Kind {
	case NewProgram, ChangedProgram:
		if c.Process != nil {
			b.Programs[c.Process.Exe] = c.Process.SHA256
		}
	case NewListener:
		if c.Listener != nil {
			b.Listeners[c.Key] = c.Listener.Exe
		}
	case NewAutorun, ChangedAutorun:
		if c.Autorun != nil {
			b.Autoruns[c.Key] = c.Autorun.Command
		}
	case ChangedFile, NewFile:
		if c.File != nil {
			b.Files[c.Key] = c.File.SHA256
		}
	case DeletedFile:
		delete(b.Files, c.Key)
	case NewDownload:
		if c.File != nil {
			b.Downloads[c.Key] = c.File.SHA256
		}
	case NewAIEgress:
		if c.Egress != nil {
			b.AIEgress[c.Key] = c.Egress.Remote
		}
	}
}

// TrustID accepts a snapshot-level finding by its id.
func (b *Baseline) TrustID(id, title string) {
	if b.Trusted == nil {
		b.Trusted = map[string]string{}
	}
	b.Trusted[id] = title
}

// Load reads a baseline, returning a new one if none exists yet.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return New(), nil
	}
	if err != nil {
		return nil, err
	}
	b := New()
	if err := json.Unmarshal(data, b); err != nil {
		return nil, err
	}
	if b.AIEgress == nil {
		b.AIEgress = map[string]string{}
	}
	if b.Trusted == nil {
		b.Trusted = map[string]string{}
	}
	return b, nil
}

// Save writes the baseline atomically with owner-only permissions.
func (b *Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func uitoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
