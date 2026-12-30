package intel

import (
	"strings"
	"testing"

	"github.com/hernalfelix/mamochi/internal/collective"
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
