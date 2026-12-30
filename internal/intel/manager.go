package intel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// SourceStatus is the public state of one source.
type SourceStatus struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Home     string    `json:"home"`
	License  string    `json:"license"`
	Kind     string    `json:"kind"`
	Detail   string    `json:"detail"`
	Count    int       `json:"count"`
	Updated  time.Time `json:"updated"`
	Active   bool      `json:"active"`
	Error    string    `json:"error,omitempty"`
	NeedsKey bool      `json:"needsKey,omitempty"`
}

// Match is one lookup hit.
type Match struct {
	Source   string `json:"source"`
	Home     string `json:"home"`
	Kind     string `json:"kind"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

type loaded struct {
	src     Source
	parsed  Parsed
	updated time.Time
	err     string
}

type domainEntry struct {
	hash [32]byte
	src  int
}

// Manager keeps all sources fresh and answers questions about them.
type Manager struct {
	Dir     string
	HTTP    *http.Client
	Sources []Source

	mu       sync.RWMutex
	data     map[string]*loaded
	ips      map[string]int // address -> source index (highest severity)
	nets     []netEntry
	domains  map[string]int
	dhashes  []domainEntry // sorted by hash, for prefix lookups
	addrs    map[string]int
	hashes   map[string]hashRef
	feed     []byte
	feedETag string
}

type netEntry struct {
	p   netip.Prefix
	src int
}

type hashRef struct {
	src    int
	family string
}

// NewManager creates a manager that caches raw downloads in dir.
func NewManager(dir string, sources []Source) *Manager {
	return &Manager{Dir: dir, Sources: sources, HTTP: &http.Client{Timeout: 3 * time.Minute}, data: map[string]*loaded{}}
}

func (m *Manager) cachePath(id string) string { return filepath.Join(m.Dir, id+".raw") }

// LoadCache parses whatever was downloaded before, so a restart serves
// intel immediately.
func (m *Manager) LoadCache() {
	if m.Dir == "" {
		return
	}
	for _, s := range m.Sources {
		p := m.cachePath(s.ID)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		parsed, err := s.Parse(b)
		if err != nil {
			continue
		}
		m.mu.Lock()
		m.data[s.ID] = &loaded{src: s, parsed: parsed, updated: st.ModTime()}
		m.mu.Unlock()
	}
	m.rebuild()
}

// Run refreshes sources when they are due until stop closes.
func (m *Manager) Run(stop <-chan struct{}) {
	for {
		changed := false
		for _, s := range m.Sources {
			if s.KeyEnv != "" && os.Getenv(s.KeyEnv) == "" {
				continue
			}
			m.mu.RLock()
			l := m.data[s.ID]
			m.mu.RUnlock()
			if l != nil && time.Since(l.updated) < s.Every {
				continue
			}
			if err := m.refresh(s); err != nil {
				log.Printf("intel %s: %v", s.ID, err)
			} else {
				changed = true
			}
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second): // be gentle with providers
			}
		}
		if changed {
			m.rebuild()
		}
		select {
		case <-stop:
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

func (m *Manager) refresh(s Source) error {
	var all []byte
	for _, u := range s.URLs {
		var req *http.Request
		if s.Method == "POST" {
			req, _ = http.NewRequest(http.MethodPost, u, strings.NewReader(s.Body))
			if strings.HasPrefix(s.Body, "{") {
				req.Header.Set("Content-Type", "application/json")
			} else {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			req, _ = http.NewRequest(http.MethodGet, u, nil)
		}
		req.Header.Set("User-Agent", "mamochi-hub/1 (+https://github.com/hernalfelix/mamochi)")
		if s.KeyEnv != "" {
			req.Header.Set(s.KeyHeader, os.Getenv(s.KeyEnv))
		}
		resp, err := m.HTTP.Do(req)
		if err != nil {
			m.setErr(s, "unreachable")
			return err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
		resp.Body.Close()
		if err != nil {
			m.setErr(s, "read error")
			return err
		}
		if resp.StatusCode != http.StatusOK {
			m.setErr(s, resp.Status)
			return fmt.Errorf("%s", resp.Status)
		}
		all = append(all, b...)
		all = append(all, '\n')
	}
	if len(s.URLs) == 1 {
		all = bytes.TrimSuffix(all, []byte("\n"))
	}
	parsed, err := s.Parse(all)
	if err != nil {
		m.setErr(s, "parse error")
		return err
	}
	if m.Dir != "" {
		_ = os.MkdirAll(m.Dir, 0o700)
		tmp := m.cachePath(s.ID) + ".tmp"
		if os.WriteFile(tmp, all, 0o600) == nil {
			_ = os.Rename(tmp, m.cachePath(s.ID))
		}
	}
	m.mu.Lock()
	m.data[s.ID] = &loaded{src: s, parsed: parsed, updated: time.Now()}
	m.mu.Unlock()
	return nil
}

func (m *Manager) setErr(s Source, e string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.data[s.ID]; l != nil {
		l.err = e
		return
	}
	m.data[s.ID] = &loaded{src: s, err: e}
}

// Set installs parsed data directly (tests and offline use).
func (m *Manager) Set(id string, p Parsed) {
	for _, s := range m.Sources {
		if s.ID == id {
			m.mu.Lock()
			m.data[id] = &loaded{src: s, parsed: p, updated: time.Now()}
			m.mu.Unlock()
		}
	}
	m.rebuild()
}

func sevRank(s string) int {
	return map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}[s]
}

// rebuild recomputes the lookup indexes and the device feed.
func (m *Manager) rebuild() {
	m.mu.RLock()
	ips := map[string]int{}
	var nets []netEntry
	domains := map[string]int{}
	addrs := map[string]int{}
	hashes := map[string]hashRef{}
	feed := collective.IntelFeed{Generated: time.Now().UTC()}
	for i, s := range m.Sources {
		l := m.data[s.ID]
		if l == nil || (len(l.parsed.Items) == 0 && len(l.parsed.Hashes) == 0) {
			continue
		}
		switch s.Kind {
		case KindIP:
			for _, ip := range l.parsed.Items {
				if old, ok := ips[ip]; !ok || sevRank(s.Severity) > sevRank(m.Sources[old].Severity) {
					ips[ip] = i
				}
			}
		case KindCIDR:
			for _, c := range l.parsed.Items {
				if p, err := netip.ParsePrefix(c); err == nil {
					nets = append(nets, netEntry{p, i})
				}
			}
		case KindDomain:
			for _, d := range l.parsed.Items {
				if old, ok := domains[d]; !ok || sevRank(s.Severity) > sevRank(m.Sources[old].Severity) {
					domains[d] = i
				}
			}
		case KindAddress:
			for _, a := range l.parsed.Items {
				addrs[a] = i
			}
		case KindHash:
			for _, h := range l.parsed.Hashes {
				hashes[h.SHA256] = hashRef{i, h.Family}
			}
		}
		switch s.Kind {
		case KindIP, KindCIDR:
			feed.Sources = append(feed.Sources, collective.IntelSource{ID: s.ID, Name: s.Name, Kind: s.Kind, Detail: s.Detail, Severity: s.Severity, Items: l.parsed.Items})
		case KindHash:
			feed.Sources = append(feed.Sources, collective.IntelSource{ID: s.ID, Name: s.Name, Kind: s.Kind, Detail: s.Detail, Severity: s.Severity, Hashes: l.parsed.Hashes})
		}
	}
	m.mu.RUnlock()

	dh := make([]domainEntry, 0, len(domains))
	for d, src := range domains {
		dh = append(dh, domainEntry{sha256.Sum256([]byte(d)), src})
	}
	sort.Slice(dh, func(i, j int) bool { return bytes.Compare(dh[i].hash[:], dh[j].hash[:]) < 0 })
	body, _ := json.Marshal(feed)
	sum := sha256.Sum256(body)

	m.mu.Lock()
	m.ips, m.nets, m.domains, m.dhashes, m.addrs, m.hashes = ips, nets, domains, dh, addrs, hashes
	m.feed, m.feedETag = body, `"`+hex.EncodeToString(sum[:8])+`"`
	m.mu.Unlock()
}

// Feed returns the device feed and its ETag.
func (m *Manager) Feed() ([]byte, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.feed == nil {
		return []byte(`{"sources":[]}`), `"empty"`
	}
	return m.feed, m.feedETag
}

// DomainPrefix returns hashed domains starting with a hex prefix.
func (m *Manager) DomainPrefix(prefix string) []collective.DomainMatch {
	prefix = strings.ToLower(prefix)
	if len(prefix) < 4 || len(prefix) > 64 {
		return nil
	}
	if len(prefix)%2 == 1 {
		prefix = prefix[:len(prefix)-1]
	}
	pb, err := hex.DecodeString(prefix)
	if err != nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	i := sort.Search(len(m.dhashes), func(i int) bool { return bytes.Compare(m.dhashes[i].hash[:], pb) >= 0 })
	out := []collective.DomainMatch{}
	for ; i < len(m.dhashes) && bytes.HasPrefix(m.dhashes[i].hash[:], pb) && len(out) < 200; i++ {
		s := m.Sources[m.dhashes[i].src]
		out = append(out, collective.DomainMatch{Hash: hex.EncodeToString(m.dhashes[i].hash[:]), Source: s.Name, Detail: s.Detail})
	}
	return out
}

func (m *Manager) match(i int) Match {
	s := m.Sources[i]
	return Match{Source: s.Name, Home: s.Home, Kind: s.Kind, Detail: s.Detail, Severity: s.Severity}
}

// Lookup checks an IP, domain, web address, blockchain address or file hash.
func (m *Manager) Lookup(q string) (string, []Match) {
	q = strings.TrimSpace(strings.ToLower(q))
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Match{}
	switch {
	case len(q) == 42 && strings.HasPrefix(q, "0x") && isHex(q[2:]):
		if i, ok := m.addrs[q]; ok {
			out = append(out, m.match(i))
		}
		return "address", out
	case len(q) == 64 && isHex(q):
		if r, ok := m.hashes[q]; ok {
			mt := m.match(r.src)
			if r.family != "" {
				mt.Detail = r.family + " " + mt.Detail
			}
			out = append(out, mt)
		}
		return "hash", out
	}
	if addr, err := netip.ParseAddr(q); err == nil {
		if i, ok := m.ips[addr.String()]; ok {
			out = append(out, m.match(i))
		}
		for _, n := range m.nets {
			if n.p.Contains(addr) {
				out = append(out, m.match(n.src))
				break
			}
		}
		return "ip", out
	}
	host := q
	if strings.Contains(q, "://") {
		if u, err := url.Parse(q); err == nil {
			host = u.Hostname()
		}
	} else if i := strings.IndexAny(q, "/?#"); i > 0 {
		host = q[:i]
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "."), "www.")
	labels := strings.Split(host, ".")
	for i := 0; i+1 < len(labels); i++ {
		if src, ok := m.domains[strings.Join(labels[i:], ".")]; ok {
			out = append(out, m.match(src))
			break
		}
		if src, ok := m.domains["www."+strings.Join(labels[i:], ".")]; ok {
			out = append(out, m.match(src))
			break
		}
	}
	return "domain", out
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// Status lists all sources with their counts.
func (m *Manager) Status() []SourceStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []SourceStatus
	for _, s := range m.Sources {
		st := SourceStatus{ID: s.ID, Name: s.Name, Home: s.Home, License: s.License, Kind: s.Kind, Detail: s.Detail}
		st.NeedsKey = s.KeyEnv != "" && os.Getenv(s.KeyEnv) == ""
		if l := m.data[s.ID]; l != nil {
			st.Count = len(l.parsed.Items) + len(l.parsed.Hashes)
			if s.Kind == KindVuln {
				st.Count = l.parsed.Total
			}
			st.Updated, st.Error = l.updated, l.err
			st.Active = st.Count > 0
		}
		out = append(out, st)
	}
	return out
}

// Summary is the intel block of the public statistics.
type Summary struct {
	Sources    []SourceStatus `json:"sources"`
	Indicators int            `json:"indicators"`
	ByKind     map[string]int `json:"byKind"`
	Vulns      []Vuln         `json:"vulns"`
	VulnTotal  int            `json:"vulnTotal"`
	Vulns30d   int            `json:"vulns30d"`
	Families   []Family       `json:"families"`
}

// Family is a malware family and how many indicators belong to it.
type Family struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Summarize builds the public summary.
func (m *Manager) Summarize() Summary {
	st := m.Status()
	s := Summary{Sources: st, ByKind: map[string]int{}, Vulns: []Vuln{}, Families: []Family{}}
	for _, x := range st {
		if x.Kind != KindVuln {
			s.Indicators += x.Count
			s.ByKind[x.Kind] += x.Count
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	fam := map[string]int{}
	cut := time.Now().AddDate(0, 0, -30).Format("2006-01-02")
	for _, l := range m.data {
		for k, v := range l.parsed.Families {
			fam[k] += v
		}
		if l.src.Kind == KindVuln {
			s.VulnTotal = l.parsed.Total
			for i, v := range l.parsed.Vulns {
				if i < 10 {
					s.Vulns = append(s.Vulns, v)
				}
				if v.Added >= cut {
					s.Vulns30d++
				}
			}
		}
	}
	for k, v := range fam {
		s.Families = append(s.Families, Family{k, v})
	}
	sort.Slice(s.Families, func(i, j int) bool {
		return s.Families[i].Count > s.Families[j].Count || (s.Families[i].Count == s.Families[j].Count && s.Families[i].Name < s.Families[j].Name)
	})
	if len(s.Families) > 10 {
		s.Families = s.Families[:10]
	}
	return s
}
