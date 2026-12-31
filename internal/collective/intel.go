package collective

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
)

type intelIndex struct {
	vulns   []detect.ExploitedVuln
	sources []IntelSource
	ips     map[string]int
	nets    []netEntry
	hashes  map[string]hashRef
	count   int
}

type netEntry struct {
	prefix netip.Prefix
	src    int
}

type hashRef struct {
	src    int
	family string
}

func buildIndex(f IntelFeed) *intelIndex {
	ix := &intelIndex{sources: f.Sources, vulns: f.Vulns, ips: map[string]int{}, hashes: map[string]hashRef{}}
	for i, s := range f.Sources {
		switch s.Kind {
		case "ip":
			for _, ip := range s.Items {
				if old, ok := ix.ips[ip]; !ok || sevRank(s.Severity) > sevRank(f.Sources[old].Severity) {
					ix.ips[ip] = i
				}
			}
		case "cidr":
			for _, c := range s.Items {
				if p, err := netip.ParsePrefix(c); err == nil {
					ix.nets = append(ix.nets, netEntry{p, i})
				}
			}
		case "hash":
			for _, h := range s.Hashes {
				ix.hashes[strings.ToLower(h.SHA256)] = hashRef{i, h.Family}
			}
		}
		ix.count += len(s.Items) + len(s.Hashes)
	}
	return ix
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func toSeverity(s string) detect.Severity {
	var v detect.Severity
	_ = v.UnmarshalText([]byte(s))
	return v
}

// Hash implements detect.Intel: collective verdicts first, then intel lists.
func (c *Client) Hash(h string) (detect.Verdict, bool) {
	h = strings.ToLower(h)
	if bad, n := c.Verdict(h); bad {
		return detect.Verdict{Source: "collective", Detail: "malware", Severity: detect.Critical, Reports: n}, true
	}
	c.mu.RLock()
	ix := c.intel
	ai, aiOK := c.ai[h]
	c.mu.RUnlock()
	if aiOK {
		d := "judged malicious by the Mamochi AI brain"
		if ai.Family != "" {
			d = ai.Family + ", " + d
		}
		return detect.Verdict{Source: "Mamochi AI", Detail: d, Severity: detect.High, Reports: ai.Devices}, true
	}
	if ix == nil {
		return detect.Verdict{}, false
	}
	if r, ok := ix.hashes[h]; ok {
		s := ix.sources[r.src]
		d := s.Detail
		if r.family != "" {
			d = r.family + " " + d
		}
		return detect.Verdict{Source: s.Name, Detail: d, Severity: toSeverity(s.Severity)}, true
	}
	return detect.Verdict{}, false
}

// IP implements detect.Intel.
func (c *Client) IP(ip string) (detect.Verdict, bool) {
	c.mu.RLock()
	ix := c.intel
	c.mu.RUnlock()
	if ix == nil {
		return detect.Verdict{}, false
	}
	if i, ok := ix.ips[ip]; ok {
		s := ix.sources[i]
		return detect.Verdict{Source: s.Name, Detail: s.Detail, Severity: toSeverity(s.Severity)}, true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return detect.Verdict{}, false
	}
	for _, n := range ix.nets {
		if n.prefix.Contains(addr) {
			s := ix.sources[n.src]
			return detect.Verdict{Source: s.Name, Detail: s.Detail, Severity: toSeverity(s.Severity)}, true
		}
	}
	return detect.Verdict{}, false
}

// Vulns returns the recently exploited vulnerabilities from the intel feed.
func (c *Client) Vulns() []detect.ExploitedVuln {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.intel == nil {
		return nil
	}
	return c.intel.vulns
}

// IntelSize is how many indicators the local intel cache holds.
func (c *Client) IntelSize() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.intel == nil {
		return 0
	}
	return c.intel.count
}

// LoadIntel reads the cached intel feed.
func (c *Client) LoadIntel(path string) {
	c.intelPath = path
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f IntelFeed
	if json.Unmarshal(b, &f) == nil {
		c.setIntel(f)
	}
	if e, err := os.ReadFile(path + ".etag"); err == nil {
		c.intelETag = string(e)
	}
}

func (c *Client) setIntel(f IntelFeed) {
	ix := buildIndex(f)
	c.mu.Lock()
	c.intel = ix
	c.intelAt = f.Generated
	c.mu.Unlock()
}

// PullIntel refreshes the intel feed if it changed. It is cheap to call:
// the hub answers 304 when nothing is new.
func (c *Client) PullIntel() (bool, error) {
	if c.Hub == "" {
		return false, errors.New("no hub configured")
	}
	req, _ := http.NewRequest(http.MethodGet, c.Hub+"/v1/intel", nil)
	if c.intelETag != "" {
		req.Header.Set("If-None-Match", c.intelETag)
	}
	cl := *c.HTTP
	cl.Timeout = 2 * time.Minute
	resp, err := cl.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("hub answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return false, err
	}
	var f IntelFeed
	if err := json.Unmarshal(b, &f); err != nil {
		return false, err
	}
	c.setIntel(f)
	c.intelETag = resp.Header.Get("ETag")
	if c.intelPath != "" {
		_ = os.WriteFile(c.intelPath, b, 0o600)
		_ = os.WriteFile(c.intelPath+".etag", []byte(c.intelETag), 0o600)
	}
	return true, nil
}

// DomainHash is how domains are compared without revealing them.
func DomainHash(host string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSuffix(host, "."))))
	return hex.EncodeToString(sum[:])
}

// CheckURL asks the hub whether the site behind a web address is on a
// phishing or scam list. Only a short hash prefix leaves the device, so the
// hub never learns which site was checked.
func (c *Client) CheckURL(raw string) (DomainMatch, bool, error) {
	if c.Hub == "" {
		return DomainMatch{}, false, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return DomainMatch{}, false, nil
	}
	labels := strings.Split(strings.ToLower(u.Hostname()), ".")
	for i := 0; i+1 < len(labels); i++ { // the host and each parent domain
		host := strings.Join(labels[i:], ".")
		h := DomainHash(host)
		var matches []DomainMatch
		resp, err := c.HTTP.Get(c.Hub + "/v1/intel/domain?prefix=" + h[:6])
		if err != nil {
			return DomainMatch{}, false, err
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&matches)
		resp.Body.Close()
		if err != nil {
			return DomainMatch{}, false, err
		}
		for _, m := range matches {
			if m.Hash == h {
				m.Hash = host
				return m, true, nil
			}
		}
	}
	return DomainMatch{}, false, nil
}

// LookupResult mirrors the hub's lookup answer.
type LookupResult struct {
	Query   string `json:"query"`
	Kind    string `json:"kind"`
	Bad     bool   `json:"bad"`
	Matches []struct {
		Source   string `json:"source"`
		Detail   string `json:"detail"`
		Severity string `json:"severity"`
	} `json:"matches"`
}

// Lookup asks the hub about a link, IP, wallet address or hash. Unlike
// CheckURL this sends the value itself, so it is only used when the user
// asks explicitly.
func (c *Client) Lookup(q string) (LookupResult, error) {
	var r LookupResult
	resp, err := c.HTTP.Get(c.Hub + "/v1/lookup?q=" + url.QueryEscape(q))
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return r, fmt.Errorf("hub answered %s", resp.Status)
	}
	return r, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
}
