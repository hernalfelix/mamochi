// Package sensor collects what Mamochi watches on its host: running
// programs, network listeners, autostart entries, important files and new
// downloads. A Snapshot is a point-in-time view; the baseline package diffs
// snapshots to find what changed.
package sensor

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Process is a running program, keyed by its executable path.
type Process struct {
	PID     int32  `json:"pid"`
	PPID    int32  `json:"ppid"`
	Parent  string `json:"parent,omitempty"`
	Name    string `json:"name"`
	Exe     string `json:"exe"`
	SHA256  string `json:"sha256,omitempty"`
	User    string `json:"user,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// Listener is a socket accepting connections.
type Listener struct {
	Addr string `json:"addr"`
	Port uint32 `json:"port"`
	PID  int32  `json:"pid"`
	Exe  string `json:"exe,omitempty"`
}

// Egress is an open connection from a program to a known AI service.
type Egress struct {
	PID     int32  `json:"pid"`
	Exe     string `json:"exe,omitempty"`
	Service string `json:"service"`
	Remote  string `json:"remote"`
}

// Autorun is something configured to start on its own: a startup entry,
// login item, service unit or scheduled task.
type Autorun struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Command string `json:"command"`
	Source  string `json:"source"`
}

// File is a watched file and its content hash.
type File struct {
	Path   string    `json:"path"`
	SHA256 string    `json:"sha256"`
	Size   int64     `json:"size"`
	MTime  time.Time `json:"mtime"`
}

// Snapshot is everything observed in one scan.
type Snapshot struct {
	Host      string     `json:"host"`
	OS        string     `json:"os"`
	TakenAt   time.Time  `json:"takenAt"`
	Processes []Process  `json:"processes"`
	Listeners []Listener `json:"listeners"`
	AIEgress  []Egress   `json:"aiEgress"`
	Autoruns  []Autorun  `json:"autoruns"`
	Files     []File     `json:"files"`
	Downloads []File     `json:"downloads"`
	Errors    []string   `json:"errors,omitempty"`
}

// Options control what a scan looks at.
type Options struct {
	// WatchedFiles are hashed on every scan; changes are reported.
	WatchedFiles []string
	// DownloadDirs are listed for new executable-looking files.
	DownloadDirs []string
	// AIServices are domains of AI/LLM APIs; connections to them are
	// reported per program. Nil means DefaultAIServices.
	AIServices map[string]string
	// SkipAIEgress disables the AI service connection check (no DNS lookups).
	SkipAIEgress bool
	// MaxHashBytes caps how much of a file is hashed (0 = 64 MiB).
	MaxHashBytes int64
}

// DefaultOptions returns the watch list for this OS.
func DefaultOptions() Options {
	home, _ := os.UserHomeDir()
	return Options{
		WatchedFiles: watchedFiles(home),
		DownloadDirs: []string{filepath.Join(home, "Downloads")},
	}
}

// Collect takes a snapshot. Individual sensor failures are recorded in
// Snapshot.Errors instead of aborting the scan.
func Collect(opts Options) Snapshot {
	host, _ := os.Hostname()
	s := Snapshot{Host: host, OS: osName(), TakenAt: time.Now().UTC()}
	limit := opts.MaxHashBytes
	if limit <= 0 {
		limit = 64 << 20
	}
	hashes := map[string]string{}
	hashOnce := func(path string) string {
		if h, ok := hashes[path]; ok {
			return h
		}
		h, _ := HashFile(path, limit)
		hashes[path] = h
		return h
	}

	procs, err := processes()
	if err != nil {
		s.Errors = append(s.Errors, "processes: "+err.Error())
	}
	for i := range procs {
		if procs[i].Exe != "" {
			procs[i].SHA256 = hashOnce(procs[i].Exe)
		}
	}
	byPID := map[int32]string{}
	for _, p := range procs {
		byPID[p.PID] = p.Name
	}
	for i := range procs {
		procs[i].Parent = byPID[procs[i].PPID]
	}
	s.Processes = procs

	conns, err := connections()
	if err != nil {
		s.Errors = append(s.Errors, "network: "+err.Error())
	}
	s.Listeners = listenersFrom(conns)
	if !opts.SkipAIEgress {
		s.AIEgress = aiEgress(conns, ResolveAIServices(opts.AIServices))
	}
	if s.Autoruns, err = autoruns(); err != nil {
		s.Errors = append(s.Errors, "autoruns: "+err.Error())
	}
	for _, p := range opts.WatchedFiles {
		if f, ok := statFile(p, hashOnce); ok {
			s.Files = append(s.Files, f)
		}
	}
	for _, dir := range opts.DownloadDirs {
		s.Downloads = append(s.Downloads, downloads(dir, hashOnce)...)
	}
	sortSnapshot(&s)
	return s
}

// HashFile returns the hex SHA-256 of at most limit bytes of path.
func HashFile(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, limit)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func statFile(path string, hash func(string) string) (File, bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return File{}, false
	}
	return File{Path: path, SHA256: hash(path), Size: st.Size(), MTime: st.ModTime().UTC()}, true
}

// riskyExt are file types that can run code when opened.
var riskyExt = map[string]bool{
	".exe": true, ".msi": true, ".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
	".js": true, ".jar": true, ".scr": true, ".lnk": true, ".hta": true, ".dll": true,
	".sh": true, ".appimage": true, ".deb": true, ".rpm": true, ".run": true,
	".dmg": true, ".pkg": true, ".app": true, ".command": true, ".iso": true,
}

// IsRiskyName reports whether a file name has an executable-looking extension.
func IsRiskyName(name string) bool {
	ext := filepath.Ext(name)
	lower := make([]byte, len(ext))
	for i := 0; i < len(ext); i++ {
		c := ext[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	return riskyExt[string(lower)]
}

func downloads(dir string, hash func(string) string) []File {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []File
	for _, e := range entries {
		if e.IsDir() || !IsRiskyName(e.Name()) {
			continue
		}
		if f, ok := statFile(filepath.Join(dir, e.Name()), hash); ok {
			out = append(out, f)
		}
	}
	return out
}

func sortSnapshot(s *Snapshot) {
	sort.Slice(s.Processes, func(i, j int) bool { return s.Processes[i].PID < s.Processes[j].PID })
	sort.Slice(s.Listeners, func(i, j int) bool { return s.Listeners[i].Port < s.Listeners[j].Port })
	sort.Slice(s.Autoruns, func(i, j int) bool {
		return s.Autoruns[i].Source+s.Autoruns[i].Name < s.Autoruns[j].Source+s.Autoruns[j].Name
	})
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Path < s.Files[j].Path })
	sort.Slice(s.Downloads, func(i, j int) bool { return s.Downloads[i].Path < s.Downloads[j].Path })
}
