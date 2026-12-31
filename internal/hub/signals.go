package hub

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Verdict values for signals.
const (
	VerdictMalicious  = "malicious"
	VerdictSuspicious = "suspicious"
	VerdictBenign     = "benign"
)

// AIVerdict is the brain's judgement of one unique signal.
type AIVerdict struct {
	Verdict    string    `json:"verdict"`
	Confidence float64   `json:"confidence"`
	Family     string    `json:"family,omitempty"`
	Reason     string    `json:"reason"`
	Rule       string    `json:"rule,omitempty"` // suggested detection, for review
	By         string    `json:"by"`             // which brain: claudia, bulk model name, intel
	At         time.Time `json:"at"`
}

// SignalEntry is one unique signal and how often it was seen.
type SignalEntry struct {
	FP        string            `json:"fp"`
	Signal    collective.Signal `json:"signal"`
	FirstSeen time.Time         `json:"firstSeen"`
	LastSeen  time.Time         `json:"lastSeen"`
	Reports   int               `json:"reports"`
	Devices   map[string]bool   `json:"devices"` // short hashes of device keys
	Verdict   *AIVerdict        `json:"verdict,omitempty"`
	// Bulk is the bulk model's pre-sort; the final verdict stays with the brain.
	Bulk *AIVerdict `json:"bulk,omitempty"`
}

// SignalStore keeps unique signals, encrypted at rest.
type SignalStore struct {
	Dir string

	mu      sync.Mutex
	priv    *ecdh.PrivateKey
	rest    []byte // at-rest key
	token   string // admin token
	entries map[string]*SignalEntry
	dirty   bool
	invs    map[string]*Investigation // in memory only
}

// MaxSignals bounds memory; the oldest settled entries go first.
const MaxSignals = 50000

// OpenSignals loads or creates the signal keys and queue in dir.
func OpenSignals(dir string) (*SignalStore, error) {
	s := &SignalStore{Dir: dir, entries: map[string]*SignalEntry{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "signal.key")
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		raw = make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
			return nil, err
		}
	}
	if s.priv, err = ecdh.X25519().NewPrivateKey(raw); err != nil {
		return nil, err
	}
	if s.rest, err = hkdf.Key(sha256.New, raw, nil, "mamochi signals at rest", 32); err != nil {
		return nil, err
	}
	tokPath := filepath.Join(dir, "admin.token")
	tok, err := os.ReadFile(tokPath)
	if err != nil || len(strings.TrimSpace(string(tok))) < 32 {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		tok = []byte(hex.EncodeToString(b))
		if err := os.WriteFile(tokPath, tok, 0o600); err != nil {
			return nil, err
		}
	}
	s.token = strings.TrimSpace(string(tok))
	if ct, err := os.ReadFile(filepath.Join(dir, "signals.bin")); err == nil {
		plain, err := collective.GCMOpen(s.rest, nil, ct)
		if err != nil {
			return nil, errors.New("signals.bin does not match signal.key")
		}
		if err := json.Unmarshal(plain, &s.entries); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// PublicKey is what devices encrypt to.
func (s *SignalStore) PublicKey() []byte { return s.priv.PublicKey().Bytes() }

// Authorized checks the admin bearer token.
func (s *SignalStore) Authorized(header string) bool {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) == 1
}

// Add opens a sealed batch from device and records each signal. known
// reports intel verdicts for hashes so they skip the AI queue.
func (s *SignalStore) Add(device string, b collective.SealedBatch, now time.Time, known func(sha string) (string, bool)) (collective.SignalReply, error) {
	var r collective.SignalReply
	sigs, err := collective.OpenSignals(s.priv, b)
	if err != nil {
		return r, errors.New("could not open the signal batch")
	}
	if len(sigs) > collective.MaxSignalsPerBatch {
		return r, errors.New("too many signals in one batch")
	}
	dh := sha256.Sum256([]byte(device))
	dev := hex.EncodeToString(dh[:6])
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sig := range sigs {
		if sig.Title == "" || len(sig.Title) > 400 {
			continue
		}
		sig.SHA256 = strings.ToLower(sig.SHA256)
		if sig.SHA256 != "" && len(sig.SHA256) != 64 {
			sig.SHA256 = ""
		}
		fp := sig.Fingerprint()
		e := s.entries[fp]
		if e == nil {
			e = &SignalEntry{FP: fp, Signal: sig, FirstSeen: now, Devices: map[string]bool{}}
			s.entries[fp] = e
			r.New++
			if sig.SHA256 != "" && known != nil {
				if detail, bad := known(sig.SHA256); bad {
					e.Verdict = &AIVerdict{Verdict: VerdictMalicious, Confidence: 1, Reason: detail, By: "intel", At: now}
				}
			}
		}
		e.LastSeen = now
		e.Reports++
		if len(e.Devices) < 10000 {
			e.Devices[dev] = true
		}
		r.Accepted++
	}
	s.dirty = true
	s.trimLocked()
	return r, nil
}

func (s *SignalStore) trimLocked() {
	if len(s.entries) <= MaxSignals {
		return
	}
	list := make([]*SignalEntry, 0, len(s.entries))
	for _, e := range s.entries {
		list = append(list, e)
	}
	// Settled benign entries first, then oldest.
	sort.Slice(list, func(i, j int) bool {
		bi := list[i].Verdict != nil && list[i].Verdict.Verdict == VerdictBenign
		bj := list[j].Verdict != nil && list[j].Verdict.Verdict == VerdictBenign
		if bi != bj {
			return bi
		}
		return list[i].LastSeen.Before(list[j].LastSeen)
	})
	for _, e := range list[:len(list)-MaxSignals] {
		delete(s.entries, e.FP)
	}
}

// SignalView is an entry as the brain sees it.
type SignalView struct {
	FP        string            `json:"fp"`
	Signal    collective.Signal `json:"signal"`
	FirstSeen time.Time         `json:"firstSeen"`
	LastSeen  time.Time         `json:"lastSeen"`
	Reports   int               `json:"reports"`
	Devices   int               `json:"devices"`
	Verdict   *AIVerdict        `json:"verdict,omitempty"`
	Bulk      *AIVerdict        `json:"bulk,omitempty"`
}

// List returns entries by status: "pending" (no final verdict), "unsorted"
// (no bulk pre-sort and no verdict), "review" (bulk said malicious or
// suspicious, or low confidence, and no final verdict) or "all".
// Most widespread first.
func (s *SignalStore) List(status string, limit int) []SignalView {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SignalView
	for _, e := range s.entries {
		switch status {
		case "pending":
			if e.Verdict != nil {
				continue
			}
		case "unsorted":
			if e.Verdict != nil || e.Bulk != nil {
				continue
			}
		case "review":
			if e.Verdict != nil || e.Bulk == nil || (e.Bulk.Verdict == VerdictBenign && e.Bulk.Confidence >= 0.8) {
				continue
			}
		}
		out = append(out, SignalView{e.FP, e.Signal, e.FirstSeen, e.LastSeen, e.Reports, len(e.Devices), e.Verdict, e.Bulk})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Devices != out[j].Devices {
			return out[i].Devices > out[j].Devices
		}
		return out[i].FirstSeen.Before(out[j].FirstSeen)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// VerdictInput is one verdict posted by the brain.
type VerdictInput struct {
	FP string `json:"fp"`
	AIVerdict
	// Bulk marks a pre-sort from the bulk model instead of a final verdict.
	Bulk bool `json:"bulk,omitempty"`
}

// SetVerdicts stores verdicts. Model output is untrusted, so every field is
// validated and clipped here.
func (s *SignalStore) SetVerdicts(in []VerdictInput, now time.Time) (int, error) {
	if len(in) > 500 {
		return 0, errors.New("too many verdicts")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range in {
		e := s.entries[v.FP]
		if e == nil {
			continue
		}
		switch v.Verdict {
		case VerdictMalicious, VerdictSuspicious, VerdictBenign:
		default:
			continue
		}
		if v.Confidence < 0 || v.Confidence > 1 {
			continue
		}
		av := v.AIVerdict
		av.Reason, av.Family, av.Rule, av.By = clipText(av.Reason, 500), clipText(av.Family, 60), clipText(av.Rule, 1000), clipText(av.By, 60)
		av.At = now
		if v.Bulk {
			e.Bulk = &av
		} else {
			e.Verdict = &av
		}
		n++
	}
	s.dirty = n > 0 || s.dirty
	return n, nil
}

func clipText(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\x00", ""))
	if len(s) > n {
		return s[:n]
	}
	return s
}

// AIFeed is what goes to every device: hashes the brain judged malicious
// with high confidence (intel hits are already in the intel feed).
func (s *SignalStore) AIFeed() []collective.AIEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []collective.AIEntry
	for _, e := range s.entries {
		v := e.Verdict
		if v == nil || v.Verdict != VerdictMalicious || v.Confidence < 0.85 || v.By == "intel" || e.Signal.SHA256 == "" {
			continue
		}
		out = append(out, collective.AIEntry{SHA256: e.Signal.SHA256, Family: v.Family, Reason: v.Reason, Confidence: v.Confidence, Devices: len(e.Devices)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SHA256 < out[j].SHA256 })
	return out
}

// SignalStats is the public summary.
type SignalStats struct {
	Unique    int `json:"unique"`
	Analysed  int `json:"analysed"`
	Malicious int `json:"malicious"`
	Pending   int `json:"pending"`
}

// Stats summarises the queue for the public site.
func (s *SignalStore) Stats() SignalStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	var st SignalStats
	for _, e := range s.entries {
		st.Unique++
		if e.Verdict == nil {
			st.Pending++
			continue
		}
		st.Analysed++
		if e.Verdict.Verdict == VerdictMalicious {
			st.Malicious++
		}
	}
	return st
}

// Save writes the encrypted queue if it changed.
func (s *SignalStore) Save() error {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	plain, err := json.Marshal(s.entries)
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return err
	}
	ct, err := collective.GCMSeal(s.rest, plain)
	if err != nil {
		return err
	}
	p := filepath.Join(s.Dir, "signals.bin")
	if err := os.WriteFile(p+".tmp", ct, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// SaveLoop saves every 30 seconds until stop closes.
func (s *SignalStore) SaveLoop(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			_ = s.Save()
		case <-stop:
			_ = s.Save()
			return
		}
	}
}
