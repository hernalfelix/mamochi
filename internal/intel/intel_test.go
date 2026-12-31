package intel

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
	"github.com/hernalfelix/mamochi/internal/geo"
)

func TestParsers(t *testing.T) {
	p, err := parseFeodo([]byte(`[{"ip_address":"162.243.103.246","port":8080,"malware":"QakBot"},{"ip_address":"bad"}]`))
	if err != nil || len(p.Items) != 1 || p.Families["QakBot"] != 1 {
		t.Fatalf("feodo: %+v %v", p, err)
	}
	p, _ = parseDrop([]byte("{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\"}\n"))
	if len(p.Items) != 1 {
		t.Fatalf("drop: %+v", p)
	}
	p, _ = parseIPsum(3)([]byte("# x\n1.2.3.4\t5\n5.6.7.8\t1\n"))
	if len(p.Items) != 1 || p.Items[0] != "1.2.3.4" {
		t.Fatalf("ipsum: %+v", p)
	}
	p, _ = parseLines(isDomain)([]byte("# c\nevil-login.example\nnot a domain\n1.2.3.4\n"))
	if len(p.Items) != 1 {
		t.Fatalf("domains: %+v", p)
	}
	p, _ = parseKEV([]byte(`{"vulnerabilities":[{"cveID":"CVE-1","dateAdded":"2026-01-01"},{"cveID":"CVE-2","dateAdded":"2026-12-01","knownRansomwareCampaignUse":"Known"}]}`))
	if p.Total != 2 || p.Vulns[0].CVE != "CVE-2" || !p.Vulns[0].Ransomware {
		t.Fatalf("kev: %+v", p)
	}
	p, err = parseBazaar([]byte(`{"query_status":"ok","data":[{"sha256_hash":"AB","signature":"AgentTesla"}]}`))
	if err != nil || p.Hashes[0].SHA256 != "ab" {
		t.Fatalf("bazaar: %+v %v", p, err)
	}
	p, err = parseThreatFox([]byte(`{"query_status":"ok","data":[{"ioc":"203.0.113.5:443","ioc_type":"ip:port","malware_printable":"Cobalt Strike"}]}`))
	if err != nil || p.Items[0] != "203.0.113.5" {
		t.Fatalf("threatfox: %+v %v", p, err)
	}
}

func TestLookupAndPrefix(t *testing.T) {
	m := NewManager("", DefaultSources())
	m.Set("feodo", Parsed{Items: []string{"203.0.113.5"}})
	m.Set("spamhaus-drop", Parsed{Items: []string{"198.51.100.0/24"}})
	m.Set("scamsniffer-domains", Parsed{Items: []string{"claim-airdrop.example"}})
	m.Set("scamsniffer-addresses", Parsed{Items: []string{"0x101ce0cedd142f199c9ef61739ae59b6611a0fc0"}})
	m.Set("malwarebazaar", Parsed{Hashes: []collective.HashItem{{SHA256: strings.Repeat("a", 64), Family: "Lumma"}}})

	check := func(q, wantKind string, want int) {
		kind, ms := m.Lookup(q)
		if kind != wantKind || len(ms) != want {
			t.Errorf("lookup %q: kind %s, %d matches %+v", q, kind, len(ms), ms)
		}
	}
	check("203.0.113.5", "ip", 1)
	check("198.51.100.77", "ip", 1)
	check("8.8.8.8", "ip", 0)
	check("https://app.claim-airdrop.example/connect?x=1", "domain", 1)
	check("www.claim-airdrop.example", "domain", 1)
	check("example.com", "domain", 0)
	check("0x101CE0CEDD142F199C9EF61739AE59B6611A0FC0", "address", 1)
	check(strings.Repeat("A", 64), "hash", 1)

	h := collective.DomainHash("claim-airdrop.example")
	got := m.DomainPrefix(h[:6])
	if len(got) != 1 || got[0].Hash != h {
		t.Fatalf("prefix lookup: %+v", got)
	}

	body, etag := m.Feed()
	if etag == "" || !strings.Contains(string(body), "203.0.113.5") || strings.Contains(string(body), "claim-airdrop") {
		t.Fatal("device feed carries addresses and hashes but never domains")
	}
	sum := m.Summarize()
	if sum.Indicators != 5 {
		t.Fatalf("indicator count: %d", sum.Indicators)
	}
}

func TestMapEvents(t *testing.T) {
	m := NewManager("", DefaultSources())
	m.Geo = &geo.DB{}
	// Without a geo database there is no map, and nothing breaks.
	m.Set("cins", Parsed{Items: []string{"1.0.0.1"}})
	if m.Summarize().Map != nil {
		t.Fatal("no map without geo data")
	}
	var cins Source
	for _, s := range m.Sources {
		if s.ID == "cins" {
			cins = s
		}
	}
	m.noteNew(cins, nil, []string{"1.0.0.1"}, time.Now())
	if len(m.events) != 0 {
		t.Fatal("a first download is not news")
	}
}

func TestMapByCountry(t *testing.T) {
	m := NewManager("", DefaultSources())
	db, err := geo.Load(strings.NewReader("1.0.0.0,1.0.0.255,AU\n2.0.0.0,2.0.0.255,FR\n3.0.0.0,3.0.0.255,US\n"))
	if err != nil {
		t.Fatal(err)
	}
	m.Geo = db
	m.Set("cins", Parsed{Items: []string{"1.0.0.1", "1.0.0.2", "9.9.9.9"}})
	m.Set("feodo", Parsed{Items: []string{"2.0.0.5"}})
	m.Set("spamhaus-drop", Parsed{Items: []string{"3.0.0.0/24"}})
	ms := m.Summarize().Map
	if ms == nil || ms.ByCountry[MapAttack]["AU"] != 2 || ms.ByCountry[MapBotnet]["FR"] != 1 || ms.ByCountry[MapBotnet]["US"] != 1 || ms.Attribution == "" {
		t.Fatalf("unexpected map: %+v", ms)
	}
	var cins Source
	for _, s := range m.Sources {
		if s.ID == "cins" {
			cins = s
		}
	}
	m.noteNew(cins, []string{"1.0.0.1"}, []string{"1.0.0.1", "1.0.0.9", "2.0.0.7"}, time.Now())
	ms = m.Summarize().Map
	if ms.Added24h[MapAttack] != 2 || len(ms.Recent) != 2 || ms.Recent[0].CC != "AU" || ms.Recent[1].CC != "FR" {
		t.Fatalf("new listings: %+v", ms)
	}
	if strings.Contains(fmtJSON(ms), "1.0.0.9") {
		t.Fatal("addresses must never be published")
	}
}

func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, DefaultSources())
	db, _ := geo.Load(strings.NewReader("1.0.0.0,1.0.0.255,AU\n"))
	m.Geo = db
	m.Set("cins", Parsed{Items: []string{"1.0.0.1", "1.0.0.2"}})
	m.Set("cisa-kev", Parsed{Total: 2, Vulns: []Vuln{{CVE: "CVE-1", Vendor: "Acme", Added: time.Now().Format("2006-01-02"), Ransomware: true}, {CVE: "CVE-2", Vendor: "Acme", Added: "2001-01-01"}}})
	h := m.History()
	if len(h.Days) != 1 || h.Days[0].Attack != 2 || h.Days[0].ByCountry["AU"][0] != 2 {
		t.Fatalf("days: %+v", h.Days)
	}
	if len(h.KEVMonthly) != 1 || h.KEVMonthly[0].Ransomware != 1 || h.KEVVendors[0].Count != 2 {
		t.Fatalf("kev: %+v %+v", h.KEVMonthly, h.KEVVendors)
	}
	// History survives a restart.
	m2 := NewManager(dir, DefaultSources())
	m2.LoadCache()
	if len(m2.History().Days) != 1 {
		t.Fatal("history not persisted")
	}
}

func TestNewKeyedParsers(t *testing.T) {
	sc := "/tmp/claude-1000/s/075560514708/scratchpad/"
	for name, f := range map[string]func([]byte) (Parsed, error){
		"otx.json": parseOTX("FileHash-SHA256"), "aipdb.json": parseAbuseIPDB,
	} {
		b, err := os.ReadFile(sc + name)
		if err != nil {
			t.Skip("sample files not present")
		}
		p, err := f(b)
		if err != nil || len(p.Items)+len(p.Hashes) == 0 {
			t.Fatalf("%s: %v %d", name, err, len(p.Items)+len(p.Hashes))
		}
		t.Logf("%s: %d items %d hashes", name, len(p.Items), len(p.Hashes))
	}
	p, err := parseURLhaus([]byte(`{"query_status":"ok","urls":[{"host":"Evil.example.com","url_status":"online","tags":["Mozi"]},{"host":"1.2.3.4","url_status":"online"},{"host":"gone.example","url_status":"offline"}]}`))
	if err != nil || len(p.Items) != 1 || p.Items[0] != "evil.example.com" {
		t.Fatalf("%v %v", err, p.Items)
	}
}
