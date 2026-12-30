package collective

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

const evil = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestThresholdNeedsDistinctDevices(t *testing.T) {
	h := NewHub("")
	now := time.Now()
	one := Report{Device: "d1", Sightings: []Sighting{{SHA256: evil, Verdict: Malicious}}}
	for i := 0; i < 10; i++ {
		h.Add(one, now)
	}
	if f := h.Feed(now); len(f.Malicious) != 0 {
		t.Fatal("one device reporting many times must not publish a hash")
	}
	h.Add(Report{Device: "d2", Sightings: one.Sightings}, now)
	h.Add(Report{Device: "d3", Sightings: one.Sightings}, now)
	f := h.Feed(now)
	if len(f.Malicious) != 1 || f.Malicious[0].Devices != 3 {
		t.Fatalf("three devices should publish the hash, got %+v", f.Malicious)
	}
	if f.Root != Root(f.Malicious) {
		t.Fatal("root must match contents")
	}
}

func TestSwarmDetection(t *testing.T) {
	h := NewHub("")
	now := time.Now()
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		h.Add(Report{Device: d, Sightings: []Sighting{{SHA256: evil, Verdict: Seen}}}, now)
	}
	if f := h.Feed(now); len(f.Swarms) != 1 {
		t.Fatalf("five devices seeing a new hash should be a swarm, got %+v", f.Swarms)
	}
	if f := h.Feed(now.Add(48 * time.Hour)); len(f.Swarms) != 0 {
		t.Fatal("swarms expire after the window")
	}
}

func TestRejectsJunk(t *testing.T) {
	h := NewHub("")
	if n := h.Add(Report{Device: "x", Sightings: []Sighting{{SHA256: "nothex", Verdict: Malicious}, {SHA256: evil, Verdict: "whatever"}}}, time.Now()); n != 0 {
		t.Fatalf("junk sightings must be ignored, %d accepted", n)
	}
}

func TestSealOpen(t *testing.T) {
	k := key(t)
	body, sig, _ := Seal(k, Report{Sightings: []Sighting{{SHA256: evil, Verdict: Malicious}}})
	var r Report
	dev, err := Open(body, sig, time.Now(), &r)
	if err != nil || dev != DeviceID(k) || len(r.Sightings) != 1 {
		t.Fatalf("open failed: %v %s %+v", err, dev, r)
	}
	tampered := []byte(strings.Replace(string(body), evil, strings.Repeat("b", 64), 1))
	if _, err := Open(tampered, sig, time.Now(), nil); err == nil {
		t.Fatal("tampered message must not verify")
	}
	if _, err := Open(body, sig, time.Now().Add(time.Hour), nil); err == nil {
		t.Fatal("old messages must be rejected")
	}
}
