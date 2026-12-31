package hub

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

func TestSignalsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	store, _ := Open("")
	sigs, err := OpenSignals(filepath.Join(dir, "signals"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&Server{Store: store, Signals: sigs}).Handler())
	defer srv.Close()

	sha := strings.Repeat("c", 64)
	send := func() collective.SignalReply {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		c := collective.NewClient(srv.URL, key, filepath.Join(dir, "feed.json"))
		r, err := c.SendSignals([]collective.Signal{{Kind: "process", Severity: "high", Title: "Unknown program talks to a botnet", SHA256: sha, Program: "updater"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := send(); r.New != 1 || r.Accepted != 1 {
		t.Fatalf("%+v", r)
	}
	if r := send(); r.New != 0 {
		t.Fatalf("duplicate counted as new: %+v", r)
	}

	// Admin needs the token.
	resp, _ := http.Get(srv.URL + "/v1/admin/signals")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin open without token: %d", resp.StatusCode)
	}
	tok, _ := os.ReadFile(filepath.Join(dir, "signals", "admin.token"))
	req, _ := http.NewRequest("GET", srv.URL+"/v1/admin/signals", nil)
	req.Header.Set("Authorization", "Bearer "+string(tok))
	resp, _ = http.DefaultClient.Do(req)
	var list []SignalView
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list) != 1 || list[0].Devices != 2 || list[0].Reports != 2 {
		t.Fatalf("%+v", list)
	}

	// A verdict from the brain lands in the feed devices download.
	body, _ := json.Marshal([]VerdictInput{
		{FP: list[0].FP, AIVerdict: AIVerdict{Verdict: "malicious", Confidence: 0.95, Family: "TestBot", Reason: "talks to a known C2", By: "claudia"}},
		{FP: list[0].FP, AIVerdict: AIVerdict{Verdict: "evil", Confidence: 2}}, // invalid, ignored
	})
	req, _ = http.NewRequest("POST", srv.URL+"/v1/admin/verdicts", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+string(tok))
	resp, _ = http.DefaultClient.Do(req)
	var stored map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&stored)
	if stored["stored"] != 1 {
		t.Fatalf("%v", stored)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c := collective.NewClient(srv.URL, key, filepath.Join(dir, "feed2.json"))
	if _, err := c.Pull(); err != nil {
		t.Fatal(err)
	}
	if v, ok := c.Hash(sha); !ok || v.Source != "Mamochi AI" || !strings.Contains(v.Detail, "TestBot") {
		t.Fatalf("AI verdict not applied: %+v %v", v, ok)
	}

	// Encrypted at rest and reloads.
	if err := sigs.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "signals", "signals.bin"))
	if bytes.Contains(raw, []byte("botnet")) {
		t.Fatal("queue stored in plain text")
	}
	again, err := OpenSignals(filepath.Join(dir, "signals"))
	if err != nil || again.Stats().Malicious != 1 {
		t.Fatalf("%v %+v", err, again.Stats())
	}
	_ = time.Now
}

func TestInvestigateFlow(t *testing.T) {
	dir := t.TempDir()
	sigs, _ := OpenSignals(filepath.Join(dir, "s"))
	inv := &Investigation{Chat: 7, Device: "d", Finding: collective.FindingSummary{ID: "f1", Title: "x"}, Created: time.Now()}
	if err := sigs.addInvestigation(inv); err != nil {
		t.Fatal(err)
	}
	if err := sigs.addInvestigation(&Investigation{Chat: 7, Device: "d", Finding: collective.FindingSummary{ID: "f1"}, Created: time.Now()}); err == nil {
		t.Fatal("duplicate investigation accepted")
	}
	p := sigs.PendingInvestigations(time.Now())
	if len(p) != 1 || len(sigs.PendingInvestigations(time.Now())) != 0 {
		t.Fatal("claiming does not work")
	}
	if _, ok := sigs.FinishInvestigation(p[0].ID); !ok {
		t.Fatal("finish failed")
	}
	if _, ok := sigs.FinishInvestigation(p[0].ID); ok {
		t.Fatal("finished twice")
	}
}
