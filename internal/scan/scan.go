// Package scan is Mamochi's antivirus engine: it checks files against
// malware hashes from the collective and trusted intel sources, and against
// built-in signature rules for malware families, stealers, miners, reverse
// shells, crypto clippers and scripts that hand a computer to an AI model.
package scan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

// Hit is one rule or intel match in a file.
type Hit struct {
	Rule     string          `json:"rule"`
	Severity detect.Severity `json:"severity"`
	Category string          `json:"category"`
	Why      string          `json:"why"`
}

// Result is the outcome for one file.
type Result struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Hits   []Hit  `json:"hits"`
}

// Worst returns the most severe hit.
func (r Result) Worst() Hit {
	var w Hit
	for _, h := range r.Hits {
		if h.Severity >= w.Severity {
			w = h
		}
	}
	return w
}

// Options tune a scan.
type Options struct {
	// MaxRuleBytes caps how much of a file the rules read (0 = 16 MiB).
	MaxRuleBytes int64
	// MaxHashBytes caps how much of a file is hashed (0 = 64 MiB, the same
	// as the sensors, so hashes line up).
	MaxHashBytes int64
	// Workers is the number of files scanned in parallel (0 = CPUs).
	Workers int
}

// File scans one file.
func File(path string, intel detect.Intel, opt Options) (Result, error) {
	if intel == nil {
		intel = detect.NoIntel{}
	}
	st, err := os.Stat(path)
	if err != nil {
		return Result{}, err
	}
	r := Result{Path: path, Size: st.Size()}
	hashLimit := opt.MaxHashBytes
	if hashLimit <= 0 {
		hashLimit = 64 << 20
	}
	r.SHA256 = sensor.HashCached(path, st, hashLimit)
	if v, bad := intel.Hash(r.SHA256); bad && r.SHA256 != "" {
		r.Hits = append(r.Hits, Hit{Rule: "intel:" + v.Source, Severity: detect.Critical, Category: string(detect.ThreatIntelHit), Why: detect.HashWhy(v)})
	}
	limit := opt.MaxRuleBytes
	if limit <= 0 {
		limit = 16 << 20
	}
	if st.Size() == 0 {
		return r, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return r, nil
	}
	data, _ := io.ReadAll(io.LimitReader(f, limit))
	f.Close()
	if isMamochi(path, data) {
		return r, nil // our own rules live inside our binary
	}
	ext := strings.ToLower(filepath.Ext(path))
	for _, rule := range Rules {
		if rule.Match(data, ext) {
			r.Hits = append(r.Hits, Hit{Rule: rule.Name, Severity: rule.Severity, Category: rule.Category, Why: rule.Why})
		}
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		inner := scanZip(path, intel)
		innerRules := map[string]bool{}
		for _, h := range inner {
			innerRules[h.Rule] = true
		}
		// An uncompressed archive also matches on the outside; keep the
		// more specific match that names the file inside.
		outer := r.Hits[:0]
		for _, h := range r.Hits {
			if !innerRules[h.Rule] || strings.HasPrefix(h.Rule, "intel:") {
				outer = append(outer, h)
			}
		}
		r.Hits = append(outer, inner...)
	}
	sort.SliceStable(r.Hits, func(i, j int) bool { return r.Hits[i].Severity > r.Hits[j].Severity })
	return r, nil
}

// Archive limits keep zip bombs harmless.
const (
	maxZipEntries    = 500
	maxZipEntryBytes = 16 << 20
	maxZipTotalBytes = 128 << 20
)

// scanZip checks the files inside a zip archive (one level deep) against
// the hash intel and the rules. Malware is very often delivered zipped.
func scanZip(path string, intel detect.Intel) []Hit {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer zr.Close()
	var hits []Hit
	var total int64
	for i, f := range zr.File {
		if i >= maxZipEntries || total >= maxZipTotalBytes {
			break
		}
		if f.FileInfo().IsDir() || f.Flags&0x1 != 0 { // skip folders and encrypted entries
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(rc, maxZipEntryBytes))
		rc.Close()
		total += int64(len(data))
		inside := " (inside the archive: " + f.Name + ")"
		sum := sha256.Sum256(data)
		if v, bad := intel.Hash(hex.EncodeToString(sum[:])); bad {
			hits = append(hits, Hit{Rule: "intel:" + v.Source, Severity: detect.Critical, Category: string(detect.ThreatIntelHit), Why: detect.HashWhy(v) + inside})
		}
		ext := strings.ToLower(filepath.Ext(f.Name))
		for _, rule := range Rules {
			if rule.Match(data, ext) {
				hits = append(hits, Hit{Rule: rule.Name, Severity: rule.Severity, Category: rule.Category, Why: rule.Why + inside})
			}
		}
	}
	return hits
}

var mamochiModule = []byte("github.com/hernalfelix/mamochi")

// isMamochi reports whether a file is a Mamochi build, which necessarily
// contains every signature it looks for.
func isMamochi(path string, data []byte) bool {
	if len(data) < 4 || !bytes.Contains(data, mamochiModule) {
		return false
	}
	magic := data[:4]
	if !bytes.Equal(magic, []byte("\x7fELF")) && !bytes.Equal(magic[:2], []byte("MZ")) &&
		!bytes.Equal(magic, []byte{0xcf, 0xfa, 0xed, 0xfe}) && !bytes.Equal(magic, []byte{0xca, 0xfe, 0xba, 0xbe}) {
		return false
	}
	info, err := buildinfo.ReadFile(path)
	return err == nil && strings.HasPrefix(info.Path, "github.com/hernalfelix/mamochi/cmd/")
}

// Progress is called as files are scanned.
type Progress func(scanned int, current string)

// skipDirs are never worth scanning and can be huge.
var skipDirs = regexp.MustCompile(`(?i)([/\\](\.mamochi[/\\]quarantine|\.git|node_modules|\.cache[/\\]huggingface|\.ollama|\.lmstudio|proc|sys|dev|run|snap|\.npm|\.cargo[/\\]registry|go[/\\]pkg[/\\]mod|windows[/\\]winsxs|\$recycle\.bin|system volume information)$)`)

// Tree scans every file under roots and returns files with hits.
func Tree(roots []string, intel detect.Intel, opt Options, progress Progress) ([]Result, int) {
	workers := opt.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	paths := make(chan string, 256)
	var (
		mu      sync.Mutex
		results []Result
		count   int
		last    time.Time
		wg      sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				r, err := File(p, intel, opt)
				mu.Lock()
				count++
				if err == nil && len(r.Hits) > 0 {
					results = append(results, r)
				}
				if progress != nil && time.Since(last) > 250*time.Millisecond {
					last = time.Now()
					progress(count, p)
				}
				mu.Unlock()
			}
		}()
	}
	seen := map[string]bool{}
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs.MatchString(p) {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || seen[p] || strings.HasSuffix(d.Name(), ".quarantine") {
				return nil
			}
			if info, err := d.Info(); err != nil || info.Size() > 512<<20 {
				return nil
			}
			seen[p] = true
			paths <- p
			return nil
		})
	}
	close(paths)
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Worst().Severity > results[j].Worst().Severity })
	if progress != nil {
		progress(count, "")
	}
	return results, count
}

// DefaultRoots are the places malware usually lands or hides.
func DefaultRoots() []string {
	home, _ := os.UserHomeDir()
	roots := []string{
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Desktop"),
		os.TempDir(),
	}
	switch runtime.GOOS {
	case "windows":
		appdata, local := os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
		roots = append(roots,
			filepath.Join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
			filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
			filepath.Join(local, "Temp"),
			filepath.Join(os.Getenv("PUBLIC")),
		)
	case "darwin":
		roots = append(roots, filepath.Join(home, "Library", "LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons", "/Users/Shared")
	default:
		roots = append(roots, filepath.Join(home, ".config", "autostart"), filepath.Join(home, ".local", "bin"), "/dev/shm", "/var/tmp")
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range roots {
		if r == "" || seen[r] {
			continue
		}
		if st, err := os.Stat(r); err == nil && st.IsDir() {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// Rule is a signature: groups of patterns that must all be present.
type Rule struct {
	Name     string
	Severity detect.Severity
	Category string
	Why      string
	// Ext limits the rule to these extensions (empty = any file).
	Ext []string
	// Groups: every group must match; within a group, at least Min of its
	// patterns must match (Min 0 means 1).
	Groups []Group
	// Prefix, when set, must match the start of the file.
	Prefix *Prefix
}

// Prefix identifies a file by the SHA-256 of its first Len bytes, so a known
// sample can be recognised without shipping a copy of it.
type Prefix struct {
	Len int
	Sum string
}

// Group is a set of alternative patterns.
type Group struct {
	Min      int
	Literals [][]byte
	Regexps  []*regexp.Regexp
	// Fold matches literals case-insensitively.
	Fold bool
}

// Match reports whether data triggers the rule.
func (r Rule) Match(data []byte, ext string) bool {
	if len(r.Ext) > 0 {
		ok := false
		for _, e := range r.Ext {
			ok = ok || e == ext
		}
		if !ok {
			return false
		}
	}
	if p := r.Prefix; p != nil {
		if len(data) < p.Len {
			return false
		}
		if sum := sha256.Sum256(data[:p.Len]); hex.EncodeToString(sum[:]) != p.Sum {
			return false
		}
	}
	var lower []byte
	for _, g := range r.Groups {
		need := g.Min
		if need <= 0 {
			need = 1
		}
		n := 0
		for _, lit := range g.Literals {
			hay := data
			if g.Fold {
				if lower == nil {
					lower = bytes.ToLower(data)
				}
				hay = lower
			}
			if bytes.Contains(hay, lit) {
				n++
			}
		}
		for _, re := range g.Regexps {
			if re.Match(data) {
				n++
			}
		}
		if n < need {
			return false
		}
	}
	return true
}
