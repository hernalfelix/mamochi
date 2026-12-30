package telegram

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hernalfelix/mamochi/internal/guard"
	"github.com/hernalfelix/mamochi/internal/state"
)

type fakeAPI struct {
	mu   sync.Mutex
	sent []map[string]any
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if strings.HasSuffix(r.URL.Path, "/sendMessage") {
		var m map[string]any
		json.Unmarshal(body, &m)
		f.mu.Lock()
		f.sent = append(f.sent, m)
		f.mu.Unlock()
	}
	w.Write([]byte(`{"ok":true,"result":true}`))
}

func msg(chat int64, text string) update {
	var u update
	json.Unmarshal([]byte(`{"update_id":1,"message":{"chat":{"id":`+itoa(chat)+`},"text":"`+text+`"}}`), &u)
	return u
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestPairingAndStrangerIgnored(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()
	g, _ := guard.Open(state.Dir(t.TempDir()))
	g.Config.TelegramToken = "test"
	b := &Bot{Token: "test", API: srv.URL, HTTP: srv.Client(), Guard: g}
	code, _ := NewPairCode(g)

	b.handle(msg(111, "/pair WRONG"))
	if g.Config.TelegramChat != 0 {
		t.Fatal("wrong code must not pair")
	}
	b.handle(msg(222, "/pair "+code))
	if g.Config.TelegramChat != 222 || g.Config.PairCode != "" {
		t.Fatal("right code pairs the chat and is used up")
	}
	before := len(api.sent)
	b.handle(msg(333, "/status"))
	if len(api.sent) != before {
		t.Fatal("unpaired chats must get no data")
	}
	b.handle(msg(222, "/status"))
	if len(api.sent) != before+1 {
		t.Fatal("paired chat gets a status reply")
	}
	if saved, _ := g.Dir.LoadConfig(); saved.TelegramChat != 222 {
		t.Fatal("pairing must persist")
	}
}
