package collective

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"
)

// HubStore aggregates reports. One device counts once per hash and verdict,
// so a single noisy or hostile device cannot push a hash into the feed.
type HubStore struct {
	// Threshold is how many distinct devices must confirm a hash as
	// malicious before it is published.
	Threshold int
	// SwarmDevices is how many distinct devices must see a new hash within
	// SwarmWindow for it to be listed as a possible swarm.
	SwarmDevices int
	SwarmWindow  time.Duration
	// Path persists the store; empty keeps it in memory.
	Path string

	mu     sync.Mutex
	Hashes map[string]*hashState `json:"hashes"`
}

type hashState struct {
	FirstSeen time.Time            `json:"firstSeen"`
	Malicious map[string]time.Time `json:"malicious"` // device -> time
	Seen      map[string]time.Time `json:"seen"`
	Reports   int                  `json:"reports"`
}

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NewHub creates a store with sensible defaults and loads Path if present.
func NewHub(path string) *HubStore {
	h := &HubStore{Threshold: 3, SwarmDevices: 5, SwarmWindow: 24 * time.Hour, Path: path, Hashes: map[string]*hashState{}}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &h.Hashes)
		}
	}
	return h
}

// Add records a verified report.
func (h *HubStore) Add(r Report, now time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	added := 0
	for _, s := range r.Sightings {
		if !hexHash.MatchString(s.SHA256) || (s.Verdict != Malicious && s.Verdict != Seen) {
			continue
		}
		st := h.Hashes[s.SHA256]
		if st == nil {
			st = &hashState{FirstSeen: now, Malicious: map[string]time.Time{}, Seen: map[string]time.Time{}}
			h.Hashes[s.SHA256] = st
		}
		st.Reports++
		if s.Verdict == Malicious {
			st.Malicious[r.Device] = now
		} else {
			st.Seen[r.Device] = now
		}
		added++
	}
	h.persist()
	return added
}

// Feed builds the current feed.
func (h *HubStore) Feed(now time.Time) Feed {
	h.mu.Lock()
	defer h.mu.Unlock()
	f := Feed{Generated: now.UTC(), Threshold: h.Threshold, Malicious: []Entry{}, Swarms: []Entry{}}
	for hash, st := range h.Hashes {
		if len(st.Malicious) >= h.Threshold {
			f.Malicious = append(f.Malicious, Entry{SHA256: hash, Reports: st.Reports, Devices: len(st.Malicious), FirstSeen: st.FirstSeen})
		}
		if now.Sub(st.FirstSeen) <= h.SwarmWindow {
			devices := map[string]bool{}
			for d := range st.Seen {
				devices[d] = true
			}
			for d := range st.Malicious {
				devices[d] = true
			}
			if len(devices) >= h.SwarmDevices {
				f.Swarms = append(f.Swarms, Entry{SHA256: hash, Reports: st.Reports, Devices: len(devices), FirstSeen: st.FirstSeen})
			}
		}
	}
	sort.Slice(f.Malicious, func(i, j int) bool { return f.Malicious[i].SHA256 < f.Malicious[j].SHA256 })
	sort.Slice(f.Swarms, func(i, j int) bool { return f.Swarms[i].Devices > f.Swarms[j].Devices })
	f.Root = Root(f.Malicious)
	return f
}

func (h *HubStore) persist() {
	if h.Path == "" {
		return
	}
	b, err := json.Marshal(h.Hashes)
	if err != nil {
		return
	}
	tmp := h.Path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, h.Path)
	}
}

// Handler serves the hub API.
func (h *HubStore) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/feed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.Feed(time.Now()))
	})
	mux.HandleFunc("POST /v1/reports", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		rep, err := Verify(body, r.Header.Get("X-Mamochi-Signature"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if len(rep.Sightings) > 500 {
			http.Error(w, "too many sightings in one report", http.StatusRequestEntityTooLarge)
			return
		}
		n := h.Add(rep, time.Now())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]int{"accepted": n})
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		n := len(h.Hashes)
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "hashes": n})
	})
	return mux
}
