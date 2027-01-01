// Package detect turns baseline changes into findings: what happened, how
// worried Mamochi is, why, and what it suggests doing about it.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
)

// Severity orders how serious a finding is.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[s]
}

// MarshalText makes severities readable in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	for i, n := range [...]string{"info", "low", "medium", "high", "critical"} {
		if string(b) == n {
			*s = Severity(i)
			return nil
		}
	}
	*s = Info
	return nil
}

// Action is a response Mamochi can offer for a finding.
type Action string

const (
	Trust      Action = "trust"
	Quarantine Action = "quarantine"
	Kill       Action = "kill"
	Disable    Action = "disable"
	Review     Action = "review"
	Update     Action = "update"
	Block      Action = "block"
)

// Finding is one thing Mamochi wants the user to know about.
type Finding struct {
	ID       string          `json:"id"`
	Severity Severity        `json:"severity"`
	Title    string          `json:"title"`
	Why      []string        `json:"why"`
	Actions  []Action        `json:"actions"`
	SHA256   string          `json:"sha256,omitempty"`
	Path     string          `json:"path,omitempty"`
	PID      int32           `json:"pid,omitempty"`
	Started  int64           `json:"started,omitempty"` // process start time in ms, when known
	Category string          `json:"category,omitempty"`
	Update   *Software       `json:"update,omitempty"` // program to update, for exploited software
	Change   baseline.Change `json:"change"`
}

// Verdict is what threat intelligence knows about a file or address.
type Verdict struct {
	Source   string   `json:"source"`   // "collective" or the intel source name
	Detail   string   `json:"detail"`   // malware family, threat type
	Severity Severity `json:"severity"` // how bad a match is
	Reports  int      `json:"reports"`  // collective: devices that confirmed it
}

// Intel answers whether a file hash or an internet address is known to be
// bad, from the collective and from trusted intel sources. Implementations
// must be safe for concurrent reads.
type Intel interface {
	Hash(sha256 string) (Verdict, bool)
	IP(ip string) (Verdict, bool)
}

// NoIntel knows nothing.
type NoIntel struct{}

// Hash implements Intel.
func (NoIntel) Hash(string) (Verdict, bool) { return Verdict{}, false }

// IP implements Intel.
func (NoIntel) IP(string) (Verdict, bool) { return Verdict{}, false }

// HashWhy explains a hash verdict.
func HashWhy(v Verdict) string {
	if v.Source == "collective" {
		return "The collective has confirmed this file as malicious (" + itoa(v.Reports) + " independent Mamochis)."
	}
	d := v.Detail
	if d == "" {
		d = "malware"
	}
	return "Known " + d + " according to " + v.Source + "."
}

var (
	doubleExt = regexp.MustCompile(`\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp4|mp3|zip|rar)[ ._-]*\.(exe|scr|bat|cmd|com|js|vbs|ps1|lnk|hta|msi|jar|app|command|sh)$`)
	tempDirs  = regexp.MustCompile(`(?i)(^/tmp/|^/var/tmp/|^/dev/shm/|\\appdata\\local\\temp\\|\\windows\\temp\\|/private/var/folders/|\\users\\public\\|/downloads/|\\downloads\\)`)
	// Command patterns commonly abused to fetch or hide code at startup.
	lolbin = regexp.MustCompile(`(?i)(powershell[^|]*-(e|enc|encodedcommand)\b|frombase64string|curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|base64\s+(-d|--decode)|mshta\s|regsvr32\s.*/i:http|certutil[^|]*-urlcache|rundll32\s+javascript:|bitsadmin\s.*/transfer|nc\s+-e|bash\s+-i\s+>&)`)
)

// Analyze scores a list of changes.
func Analyze(changes []baseline.Change, intel Intel) []Finding {
	if intel == nil {
		intel = NoIntel{}
	}
	out := make([]Finding, 0, len(changes))
	for _, c := range changes {
		out = append(out, analyze(c, intel))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

func analyze(c baseline.Change, intel Intel) Finding {
	f := Finding{ID: findingID(c), Change: c, Severity: Info}
	raise := func(s Severity, why string) {
		if s > f.Severity {
			f.Severity = s
		}
		f.Why = append(f.Why, why)
	}
	checkHash := func(h string) {
		if h == "" {
			return
		}
		f.SHA256 = h
		if v, bad := intel.Hash(h); bad {
			raise(Critical, HashWhy(v))
		}
	}

	switch c.Kind {
	case baseline.NewProgram, baseline.ChangedProgram:
		p := c.Process
		f.Path, f.PID = p.Exe, p.PID
		if c.Kind == baseline.ChangedProgram {
			f.Title = "Program changed on disk: " + filepath.Base(p.Exe)
			raise(Medium, "The file behind a known program has different contents than before. Updates do this, and so does tampering.")
		} else {
			f.Title = "New program running: " + filepath.Base(p.Exe)
			raise(Low, "Mamochi has not seen this program on this device before.")
		}
		if tempDirs.MatchString(normalize(p.Exe)) {
			raise(High, "It runs from a temporary or download folder, where installed software rarely lives.")
		}
		if strings.HasSuffix(p.Exe, " (deleted)") {
			raise(High, "Its file was deleted while it kept running, a common way to hide.")
		}
		if lolbin.MatchString(p.Cmdline) {
			raise(High, "Its command line uses a pattern often used to download or hide code.")
		}
		if sig, ok := Match(*p); ok {
			f.Title = sig.Name + " started: " + filepath.Base(p.Exe)
			f.Category = string(sig.Category)
			sev, why := aiProcess(sig, *p)
			for _, w := range why {
				raise(sev, w)
			}
		}
		checkHash(p.SHA256)
		f.Actions = []Action{Trust, Kill, Quarantine}
	case baseline.NewListener:
		l := c.Listener
		f.PID, f.Path = l.PID, l.Exe
		name := filepath.Base(l.Exe)
		if l.Exe == "" {
			name = "an unknown program"
		}
		f.Title = "New open port " + uitoa(l.Port) + " by " + name
		if l.Addr == "0.0.0.0" || l.Addr == "::" {
			raise(Medium, "It accepts connections from other machines on the network, not only from this device.")
		} else if c.KnownProgram {
			raise(Info, "A program Mamochi already knows opened a port that only this device can reach.")
		} else {
			raise(Low, "It only accepts connections from this device.")
		}
		if l.Exe != "" && tempDirs.MatchString(normalize(l.Exe)) {
			raise(High, "The program listening runs from a temporary or download folder.")
		}
		if l.Port == 9222 || l.Port == 9229 {
			f.Category = string(BrowserControl)
			raise(High, "This is a remote-debugging port. Anything that reaches it can drive the browser or app behind it, including logged-in sessions.")
		}
		if name, ok := knownLLMPorts[l.Port]; ok && (l.Addr == "0.0.0.0" || l.Addr == "::") {
			f.Category = string(LLMRuntime)
			raise(High, "This is the default port of "+name+". An AI model server open to the network can be used by anyone who reaches it.")
		}
		f.Actions = []Action{Trust, Kill}
	case baseline.NewAutorun, baseline.ChangedAutorun:
		a := c.Autorun
		f.Path = a.Source
		if handled := analyzeSpecialAutorun(&f, c, raise); handled {
			break
		}
		f.Title = "New startup entry: " + a.Name
		raise(Medium, "Something set itself up to start automatically ("+a.Kind+"). This is how most malware survives a restart.")
		if c.Kind == baseline.ChangedAutorun {
			f.Title = "Startup entry changed: " + a.Name
		}
		if tempDirs.MatchString(normalize(a.Command)) {
			raise(High, "It starts something from a temporary or download folder.")
		}
		if lolbin.MatchString(a.Command) {
			raise(High, "Its command uses a pattern often used to download or hide code.")
		}
		f.Actions = []Action{Trust, Disable}
	case baseline.ChangedFile, baseline.NewFile, baseline.DeletedFile:
		file := c.File
		f.Path = file.Path
		sev, why := fileRisk(file.Path)
		switch c.Kind {
		case baseline.ChangedFile:
			f.Title = "Protected file changed: " + file.Path
			raise(sev, why)
			f.Actions = []Action{Trust, Review}
		case baseline.NewFile:
			f.Title = "New file in a protected place: " + file.Path
			raise(sev, why)
			checkHash(file.SHA256)
			f.Actions = []Action{Trust, Quarantine}
		default:
			f.Title = "Protected file deleted: " + file.Path
			if sev > Medium {
				sev = Medium
			}
			raise(sev, "A file Mamochi was protecting is gone. Ransomware and cleanup scripts delete files; so do normal updates.")
			f.Actions = []Action{Trust, Review}
		}
	case baseline.NewAIEgress:
		e := c.Egress
		f.PID, f.Path = e.PID, e.Exe
		f.Category = "AI service connection"
		name := filepath.Base(e.Exe)
		if e.Exe == "" {
			name = "an unknown program"
		}
		f.Title = name + " is talking to " + e.Service
		raise(Medium, "This program has not been seen talking to an AI service before. Agents and data-stealing tools use these APIs to think and to send out what they collect.")
		if e.Exe != "" && tempDirs.MatchString(normalize(e.Exe)) {
			raise(High, "It runs from a temporary or download folder.")
		}
		f.Actions = []Action{Trust, Kill}
	case baseline.NewDownload:
		file := c.File
		f.Path = file.Path
		f.Title = "New download: " + filepath.Base(file.Path)
		raise(Info, "A new file that can run code was saved to your downloads.")
		if doubleExt.MatchString(strings.ToLower(filepath.Base(file.Path))) {
			raise(High, "Its name hides a program behind a document extension (like .pdf.exe), a classic trick to make you open it.")
		}
		checkHash(file.SHA256)
		f.Actions = []Action{Trust, Quarantine}
	}
	return f
}

// Raise is how analyzers add a reason and lift the severity.
type Raise func(Severity, string)

func fileRisk(path string) (Severity, string) {
	p := strings.ToLower(normalize(path))
	switch {
	case strings.HasSuffix(p, "/ld.so.preload"):
		return Critical, "This file forces code into every program on the system. It is almost never used legitimately."
	case strings.HasSuffix(p, "/authorized_keys"):
		return High, "This file decides who can log in to this device over SSH without a password."
	case strings.HasSuffix(p, "/sudoers"), strings.HasSuffix(p, "/passwd"):
		return High, "This file controls accounts and admin rights."
	case strings.HasSuffix(p, "/hosts"):
		return Medium, "This file can redirect websites, for example sending a bank domain to another server."
	case strings.HasSuffix(p, "rc"), strings.HasSuffix(p, "/.profile"), strings.HasSuffix(p, "profile.ps1"):
		return Medium, "A shell startup file changed. Code added here runs every time a terminal opens."
	case strings.HasSuffix(p, ".json") && (strings.Contains(p, "claude") || strings.Contains(p, "cursor") || strings.Contains(p, "mcp")):
		return Medium, "An AI assistant's tool configuration changed. Added tools can read files or run commands when the assistant uses them."
	default:
		return Medium, "A file in a folder you asked Mamochi to protect changed."
	}
}

func normalize(p string) string {
	return strings.ReplaceAll(strings.ToLower(p), "\\\\", "\\")
}

func findingID(c baseline.Change) string {
	sum := sha256.Sum256([]byte(string(c.Kind) + "\x00" + c.Key))
	return hex.EncodeToString(sum[:])[:12]
}

func itoa(n int) string { return uitoa(uint32(n)) }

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
