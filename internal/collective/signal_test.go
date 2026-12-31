package collective

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSealOpenSignals(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	in := []Signal{{Kind: "process", Title: "AI agent started nmap", SHA256: strings.Repeat("a", 64)}}
	b, err := SealSignals(priv.PublicKey().Bytes(), in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.Data, "nmap") {
		t.Fatal("not encrypted")
	}
	out, err := OpenSignals(priv, b)
	if err != nil || len(out) != 1 || out[0].Title != in[0].Title {
		t.Fatalf("%v %+v", err, out)
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := OpenSignals(other, b); err == nil {
		t.Fatal("wrong key opened the batch")
	}
	b.Data = b.Data[:len(b.Data)-4] + "AAAA"
	if _, err := OpenSignals(priv, b); err == nil {
		t.Fatal("tampered batch opened")
	}
}

func TestScrubber(t *testing.T) {
	sc := &Scrubber{repl: []string{"/home/alice", "<home>", "alice", "<user>", "alices-laptop", "<host>"}}
	got := sc.Text(`/home/alice/.config/autostart/x.desktop by ALICE on alices-laptop to 192.168.1.20 and 10.0.0.3, mail bob@example.com, other /home/bob/x, C:\Users\Carol\AppData, 8.8.8.8`)
	for _, bad := range []string{"alice", "ALICE", "192.168", "10.0.0.3", "bob@", "/home/bob", "Carol"} {
		if strings.Contains(got, bad) {
			t.Fatalf("leaked %q: %s", bad, got)
		}
	}
	if !strings.Contains(got, "8.8.8.8") || !strings.Contains(got, "<home>/.config/autostart") {
		t.Fatalf("over-scrubbed: %s", got)
	}
	s := sc.Scrub(Signal{Title: "x", Program: "/home/alice/bin/miner", Why: []string{"1", "2", "3", "4", "5"}})
	if s.Program != "miner" || len(s.Why) != 4 {
		t.Fatalf("%+v", s)
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Signal{Kind: "process", Title: "t", SHA256: "AB", Program: "X"}
	b := Signal{Kind: "process", Title: "t", SHA256: "ab", Program: "x", Why: []string{"differs"}}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("same thing, different fingerprint")
	}
}
