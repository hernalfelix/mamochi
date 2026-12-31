package geo

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

const sample = `1.0.0.0,1.0.0.255,AU
1.0.1.0,1.0.3.255,CN
8.8.8.0,8.8.8.255,US
2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP
10.0.0.0,10.255.255.255,ZZ
`

func TestLookup(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(sample))
	_ = w.Close()
	for name, r := range map[string]*strings.Reader{"plain": strings.NewReader(sample), "gzip": strings.NewReader(gz.String())} {
		s, err := Parse(r)
		if err != nil || len(s) != 3 {
			t.Fatalf("%s: %d spans, %v", name, len(s), err)
		}
		d := &DB{}
		d.set(s, "2026-12")
		for in, want := range map[string]string{"1.0.0.7": "AU", "1.0.2.1": "CN", "8.8.8.8": "US", "8.8.9.1": "", "10.1.1.1": "", "0.0.0.1": "", "1.0.1.0/24": "CN", "nonsense": ""} {
			if got := d.CountryOf(in); got != want {
				t.Errorf("%s: %s -> %q, want %q", name, in, got, want)
			}
		}
	}
	var nilDB *DB
	if nilDB.CountryOf("8.8.8.8") != "" || nilDB.Ready() {
		t.Fatal("nil DB must answer nothing")
	}
}
