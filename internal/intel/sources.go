// Package intel collects trusted public threat intelligence for the hub:
// botnet command servers, attacker addresses, hijacked networks, phishing
// and crypto scam sites, wallet drainer addresses, malware hashes and
// actively exploited vulnerabilities. Devices download the address and hash
// lists; domains stay on the hub and are checked with hash prefixes so the
// hub never learns which site a device asked about.
package intel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Kinds of indicator lists.
const (
	KindIP      = "ip"
	KindCIDR    = "cidr"
	KindDomain  = "domain"
	KindAddress = "address" // blockchain address
	KindHash    = "hash"
	KindVuln    = "vuln"
)

// Vuln is an actively exploited vulnerability.
type Vuln struct {
	CVE        string `json:"cve"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Name       string `json:"name"`
	Added      string `json:"added"`
	Ransomware bool   `json:"ransomware"`
}

// Parsed is what one fetch of a source yields.
type Parsed struct {
	Items    []string
	Hashes   []collective.HashItem
	Vulns    []Vuln
	Families map[string]int
	Total    int // for vulns: full catalog size
}

// Source is one trusted feed.
type Source struct {
	ID       string
	Name     string
	Home     string // provider page, shown on the website
	License  string
	Kind     string
	Detail   string // what a match means
	Severity string
	Every    time.Duration
	// URLs are fetched and concatenated. {KEY} is replaced by the auth key.
	URLs []string
	// Method and Body for API sources (POST); empty means GET.
	Method string
	Body   string
	// KeyEnv names the environment variable holding an API key. Sources
	// with a key requirement are skipped until it is set.
	KeyEnv    string
	KeyHeader string
	Parse     func([]byte) (Parsed, error)
}

// DefaultSources are free sources whose terms allow this use.
func DefaultSources() []Source {
	return []Source{
		{ID: "feodo", Name: "abuse.ch Feodo Tracker", Home: "https://feodotracker.abuse.ch/", License: "CC0",
			Kind: KindIP, Detail: "botnet command server", Severity: "critical", Every: time.Hour,
			URLs: []string{"https://feodotracker.abuse.ch/downloads/ipblocklist.json"}, Parse: parseFeodo},
		{ID: "spamhaus-drop", Name: "Spamhaus DROP", Home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", License: "free use",
			Kind: KindCIDR, Detail: "hijacked or criminal network", Severity: "high", Every: 12 * time.Hour,
			URLs: []string{"https://www.spamhaus.org/drop/drop_v4.json"}, Parse: parseDrop},
		{ID: "et-compromised", Name: "Emerging Threats compromised hosts", Home: "https://rules.emergingthreats.net/", License: "free use",
			Kind: KindIP, Detail: "compromised host", Severity: "medium", Every: 6 * time.Hour,
			URLs: []string{"https://rules.emergingthreats.net/blockrules/compromised-ips.txt"}, Parse: parseLines(isIP)},
		{ID: "cins", Name: "CINS Army", Home: "https://cinsscore.com/", License: "free use",
			Kind: KindIP, Detail: "active attacker", Severity: "medium", Every: 6 * time.Hour,
			URLs: []string{"https://cinsscore.com/list/ci-badguys.txt"}, Parse: parseLines(isIP)},
		{ID: "ipsum", Name: "IPsum (3+ blocklists)", Home: "https://github.com/stamparm/ipsum", License: "Unlicense",
			Kind: KindIP, Detail: "address on 3 or more blocklists", Severity: "medium", Every: 12 * time.Hour,
			URLs: []string{"https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"}, Parse: parseIPsum(3)},
		{ID: "blocklist-de", Name: "blocklist.de", Home: "https://www.blocklist.de/", License: "free use",
			Kind: KindIP, Detail: "reported attacker", Severity: "low", Every: 6 * time.Hour,
			URLs: []string{"https://lists.blocklist.de/lists/all.txt"}, Parse: parseLines(isIP)},
		{ID: "scamsniffer-domains", Name: "ScamSniffer scam sites", Home: "https://github.com/scamsniffer/scam-database", License: "GPL-3.0",
			Kind: KindDomain, Detail: "crypto scam or wallet drainer site", Severity: "critical", Every: 6 * time.Hour,
			URLs: []string{"https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json"}, Parse: parseJSONStrings},
		{ID: "scamsniffer-addresses", Name: "ScamSniffer drainer addresses", Home: "https://github.com/scamsniffer/scam-database", License: "GPL-3.0",
			Kind: KindAddress, Detail: "wallet drainer address", Severity: "critical", Every: 6 * time.Hour,
			URLs: []string{"https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json"}, Parse: parseJSONStrings},
		{ID: "phishing-database", Name: "Phishing.Database", Home: "https://github.com/mitchellkrogza/Phishing.Database", License: "MIT",
			Kind: KindDomain, Detail: "phishing site", Severity: "high", Every: 12 * time.Hour,
			URLs: []string{
				"https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE1.txt",
				"https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE2.txt",
			}, Parse: parseLines(isDomain)},
		{ID: "cisa-kev", Name: "CISA Known Exploited Vulnerabilities", Home: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", License: "public domain",
			Kind: KindVuln, Detail: "vulnerability exploited in the wild", Severity: "high", Every: 12 * time.Hour,
			URLs: []string{"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}, Parse: parseKEV},
		// abuse.ch sources need a free Auth-Key since October 2026.
		{ID: "malwarebazaar", Name: "abuse.ch MalwareBazaar", Home: "https://bazaar.abuse.ch/", License: "CC0",
			Kind: KindHash, Detail: "malware", Severity: "critical", Every: time.Hour, KeyEnv: "ABUSECH_AUTH_KEY", KeyHeader: "Auth-Key",
			URLs: []string{"https://mb-api.abuse.ch/api/v1/"}, Method: "POST", Body: "query=get_recent&selector=time", Parse: parseBazaar},
		{ID: "threatfox", Name: "abuse.ch ThreatFox", Home: "https://threatfox.abuse.ch/", License: "CC0",
			Kind: KindIP, Detail: "malware command server", Severity: "critical", Every: time.Hour, KeyEnv: "ABUSECH_AUTH_KEY", KeyHeader: "Auth-Key",
			URLs: []string{"https://threatfox-api.abuse.ch/api/v1/"}, Method: "POST", Body: `{"query":"get_iocs","days":3}`, Parse: parseThreatFox},
	}
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func isDomain(s string) bool {
	if len(s) < 4 || len(s) > 253 || !strings.Contains(s, ".") || isIP(s) {
		return false
	}
	for _, c := range s {
		if !(c == '.' || c == '-' || c == '_' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func parseLines(valid func(string) bool) func([]byte) (Parsed, error) {
	return func(b []byte) (Parsed, error) {
		var p Parsed
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := strings.ToLower(strings.TrimSpace(sc.Text()))
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			if f := strings.Fields(line); len(f) > 0 {
				line = f[0]
			}
			if valid(line) {
				p.Items = append(p.Items, line)
			}
		}
		if len(p.Items) == 0 {
			return p, errors.New("no entries")
		}
		return p, nil
	}
}

func parseIPsum(min int) func([]byte) (Parsed, error) {
	return func(b []byte) (Parsed, error) {
		var p Parsed
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) != 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			if n, err := strconv.Atoi(f[1]); err == nil && n >= min && isIP(f[0]) {
				p.Items = append(p.Items, f[0])
			}
		}
		if len(p.Items) == 0 {
			return p, errors.New("no entries")
		}
		return p, nil
	}
}

func parseFeodo(b []byte) (Parsed, error) {
	var rows []struct {
		IP      string `json:"ip_address"`
		Malware string `json:"malware"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return Parsed{}, err
	}
	p := Parsed{Families: map[string]int{}}
	for _, r := range rows {
		if isIP(r.IP) {
			p.Items = append(p.Items, r.IP)
			if r.Malware != "" {
				p.Families[r.Malware]++
			}
		}
	}
	return p, nil
}

func parseDrop(b []byte) (Parsed, error) {
	var p Parsed
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var row struct {
			CIDR string `json:"cidr"`
		}
		if json.Unmarshal(sc.Bytes(), &row) == nil && row.CIDR != "" {
			if _, err := netip.ParsePrefix(row.CIDR); err == nil {
				p.Items = append(p.Items, row.CIDR)
			}
		}
	}
	if len(p.Items) == 0 {
		return p, errors.New("no entries")
	}
	return p, nil
}

func parseJSONStrings(b []byte) (Parsed, error) {
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return Parsed{}, err
	}
	p := Parsed{}
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			p.Items = append(p.Items, s)
		}
	}
	return p, nil
}

func parseKEV(b []byte) (Parsed, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Parsed{}, err
	}
	p := Parsed{Total: len(doc.Vulnerabilities)}
	for _, v := range doc.Vulnerabilities {
		p.Vulns = append(p.Vulns, Vuln{CVE: v.CVE, Vendor: v.Vendor, Product: v.Product, Name: v.Name, Added: v.Added, Ransomware: strings.EqualFold(v.Ransomware, "Known")})
	}
	sort.SliceStable(p.Vulns, func(i, j int) bool { return p.Vulns[i].Added > p.Vulns[j].Added })
	return p, nil
}

func parseBazaar(b []byte) (Parsed, error) {
	var doc struct {
		Status string `json:"query_status"`
		Data   []struct {
			SHA256    string `json:"sha256_hash"`
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Parsed{}, err
	}
	if doc.Status != "ok" {
		return Parsed{}, errors.New("malwarebazaar: " + doc.Status)
	}
	p := Parsed{Families: map[string]int{}}
	for _, d := range doc.Data {
		p.Hashes = append(p.Hashes, collective.HashItem{SHA256: strings.ToLower(d.SHA256), Family: d.Signature})
		if d.Signature != "" {
			p.Families[d.Signature]++
		}
	}
	return p, nil
}

func parseThreatFox(b []byte) (Parsed, error) {
	var doc struct {
		Status string `json:"query_status"`
		Data   []struct {
			IOC     string `json:"ioc"`
			Type    string `json:"ioc_type"`
			Malware string `json:"malware_printable"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Parsed{}, err
	}
	if doc.Status != "ok" {
		return Parsed{}, errors.New("threatfox: " + doc.Status)
	}
	p := Parsed{Families: map[string]int{}}
	for _, d := range doc.Data {
		if d.Type == "ip:port" {
			ip := d.IOC
			if i := strings.LastIndex(ip, ":"); i > 0 {
				ip = ip[:i]
			}
			if isIP(ip) {
				p.Items = append(p.Items, ip)
			}
		}
		if d.Malware != "" {
			p.Families[d.Malware]++
		}
	}
	return p, nil
}
