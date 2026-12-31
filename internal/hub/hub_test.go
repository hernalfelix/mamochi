package hub

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

type fakeTG struct {
	mu   sync.Mutex
	sent []map[string]any
}

func (f *fakeTG) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch {
	case strings.HasSuffix(r.URL.Path, "/getMe"):
		w.Write([]byte(`{"ok":true,"result":{"username":"MamochiTestBot"}}`))
		return
	case strings.HasSuffix(r.URL.Path, "/sendMessage"):
		var m map[string]any
		json.Unmarshal(body, &m)
		f.mu.Lock()
		f.sent = append(f.sent, m)
		f.mu.Unlock()
	}
	w.Write([]byte(`{"ok":true,"result":true}`))
}

func (f *fakeTG) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.sent {
		out = append(out, m["text"].(string))
	}
	return out
}

func msg(chat int64, text string) update {
	var u update
	b, _ := json.Marshal(map[string]any{"update_id": 1, "message": map[string]any{"chat": map[string]any{"id": chat}, "text": text}})
	json.Unmarshal(b, &u)
	return u
}

func tap(chat int64, data string) update {
	var u update
	b, _ := json.Marshal(map[string]any{"update_id": 2, "callback_query": map[string]any{"id": "q", "data": data, "message": map[string]any{"chat": map[string]any{"id": chat}}}})
	json.Unmarshal(b, &u)
	return u
}

func newKey(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func setup(t *testing.T) (*Server, *fakeTG, *httptest.Server) {
	store, err := Open(filepath.Join(t.TempDir(), "hub.json"))
	if err != nil {
		t.Fatal(err)
	}
	tg := &fakeTG{}
	tgs := httptest.NewServer(tg)
	t.Cleanup(tgs.Close)
	bot := &Bot{Token: "t", API: tgs.URL, HTTP: tgs.Client(), Store: store}
	var me struct{ Username string }
	if err := bot.call("getMe", map[string]any{}, &me); err != nil {
		t.Fatal(err)
	}
	bot.Username = me.Username
	srv := &Server{Store: store, Bot: bot, TrustCountryHeader: true}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return srv, tg, hs
}

func beat(t *testing.T, c *collective.Client, h collective.Heartbeat) collective.HeartbeatReply {
	r, err := c.Beat(h)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLinkAlertActResult(t *testing.T) {
	srv, tg, hs := setup(t)
	key := newKey(t)
	c := collective.NewClient(hs.URL, key, filepath.Join(t.TempDir(), "feed.json"))

	finding := collective.FindingSummary{ID: "abc123abc123", Label: "Local LLM Runtime", Severity: "high"}
	if r := beat(t, c, collective.Heartbeat{OS: "linux", Mood: "fighting", Findings: []collective.FindingSummary{finding}}); r.Linked {
		t.Fatal("new device must not be linked")
	}
	if st := srv.Store.Stats(time.Now()); st.Detections.Total != 1 || st.Devices.Total != 1 {
		t.Fatalf("anonymous detection should count once: %+v", st.Detections)
	}

	link, err := c.LinkCode()
	if err != nil || len(link.Code) != 6 || link.Bot != "MamochiTestBot" {
		t.Fatalf("link code: %+v %v", link, err)
	}
	srv.Bot.Handle(msg(42, "/link WRONG1"))
	if len(srv.Store.ChatDevices(42)) != 0 {
		t.Fatal("wrong code must not link")
	}
	srv.Bot.Handle(msg(42, "/link "+strings.ToLower(link.Code)))
	if len(srv.Store.ChatDevices(42)) != 1 {
		t.Fatal("right code links (case-insensitive)")
	}
	srv.Bot.Handle(msg(43, "/link "+link.Code))
	if len(srv.Store.ChatDevices(43)) != 0 {
		t.Fatal("codes are single use")
	}

	finding.Title, finding.Why, finding.Actions = "Ollama started: ollama", []string{"a reason"}, []string{"trust", "kill", "review"}
	r := beat(t, c, collective.Heartbeat{OS: "linux", Host: "felix-pc", Findings: []collective.FindingSummary{finding}})
	if !r.Linked {
		t.Fatal("device should now be linked")
	}
	waitFor(t, func() bool { return contains(tg.texts(), "Ollama started") })
	if st := srv.Store.Stats(time.Now()); st.Detections.Total != 1 {
		t.Fatal("the same finding must not be counted twice")
	}

	short := srv.Store.ChatDevices(42)[0].Short()
	srv.Bot.Handle(tap(99, "a:"+short+":"+finding.ID+":kill"))
	if len(beat(t, c, collective.Heartbeat{Host: "felix-pc"}).Commands) != 0 {
		t.Fatal("a chat that is not linked must not queue commands")
	}
	srv.Bot.Handle(tap(42, "a:"+short+":"+finding.ID+":kill"))
	r = beat(t, c, collective.Heartbeat{Host: "felix-pc"})
	if len(r.Commands) != 1 || r.Commands[0].Action != "kill" {
		t.Fatalf("expected the kill command, got %+v", r.Commands)
	}
	beat(t, c, collective.Heartbeat{Host: "felix-pc", Results: []collective.CommandResult{{ID: r.Commands[0].ID, OK: true, Message: "Stopped process 7."}}})
	waitFor(t, func() bool { return contains(tg.texts(), "Stopped process 7.") })
	if len(beat(t, c, collective.Heartbeat{}).Commands) != 0 {
		t.Fatal("finished commands leave the queue")
	}
	if _, f, err := srv.Store.Finding(short, 42, finding.ID); err != nil || f.Title != finding.Title {
		t.Fatalf("closed alerts stay investigable: %+v %v", f, err)
	}
	if _, _, err := srv.Store.Finding(short, 99, finding.ID); err == nil {
		t.Fatal("other chats must not reach a device's findings")
	}

	srv.Bot.Handle(msg(42, "/unlink 1"))
	if beat(t, c, collective.Heartbeat{}).Linked {
		t.Fatal("unlinked device")
	}
}

func TestCountryFromCloudflareAndStatsEndpoint(t *testing.T) {
	_, _, hs := setup(t)
	key := newKey(t)
	body, sig, _ := collective.Seal(key, collective.Heartbeat{OS: "windows", Findings: []collective.FindingSummary{{ID: "x1", Label: "Disguised download", Severity: "high", Path: "C:/secret/path.exe", Title: "secret title"}}})
	req, _ := http.NewRequest("POST", hs.URL+"/v1/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("X-Mamochi-Signature", sig)
	req.Header.Set("CF-IPCountry", "de")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("heartbeat failed: %v %v", err, resp.Status)
	}
	resp, _ = http.Get(hs.URL + "/v1/stats")
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("public stats must never contain titles or paths")
	}
	var st Stats
	json.Unmarshal(raw, &st)
	if len(st.Countries) != 1 || st.Countries[0].CC != "DE" || st.Countries[0].Detections != 1 {
		t.Fatalf("country stats wrong: %+v", st.Countries)
	}
	if len(st.Recent) != 1 || st.Recent[0].Label != "Disguised download" {
		t.Fatalf("recent events wrong: %+v", st.Recent)
	}
	if resp, _ := http.Get(hs.URL + "/"); resp.StatusCode != 200 {
		t.Fatal("website should be served")
	}
}

func TestStorePersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hub.json")
	s, _ := Open(p)
	s.Beat(strings.Repeat("ab", 32), "FR", collective.Heartbeat{Findings: []collective.FindingSummary{{ID: "1", Label: "New program", Severity: "low"}}}, time.Now())
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil || s2.Total != 1 || len(s2.Devices) != 1 {
		t.Fatalf("reload failed: %v %+v", err, s2.Total)
	}
}

func contains(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, ok func() bool) {
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestCleanURLs(t *testing.T) {
	store, _ := Open("")
	srv := httptest.NewServer((&Server{Store: store}).Handler())
	defer srv.Close()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, _ := c.Get(srv.URL + "/docs")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("/docs: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	resp, _ = c.Get(srv.URL + "/docs.html")
	if resp.StatusCode != 301 || resp.Header.Get("Location") != "/docs" {
		t.Fatalf("/docs.html: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = c.Get(srv.URL + "/index.html")
	if resp.StatusCode != 301 || resp.Header.Get("Location") != "/" {
		t.Fatalf("/index.html: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
