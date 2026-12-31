package hub

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hernalfelix/mamochi/internal/intel"
)

func TestIndicators(t *testing.T) {
	text := `URGENT!! claim at https://evil-claim.xyz/airdrop?id=1, or visit uniswap-app.co.
send to 0x1111111111111111111111111111111111111111 then run setup.exe from 10.0.0.1.
hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`
	got := strings.Join(indicators(text, 10), " | ")
	for _, want := range []string{"https://evil-claim.xyz/airdrop?id=1", "uniswap-app.co", "0x1111111111111111111111111111111111111111", "10.0.0.1", "9f86d081"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "setup.exe") || strings.Contains(got, "| evil-claim.xyz") {
		t.Fatalf("file names and repeated hosts are not indicators: %s", got)
	}
}

func private(chat int64, text string) update {
	var u update
	b, _ := json.Marshal(map[string]any{"update_id": 3, "message": map[string]any{"chat": map[string]any{"id": chat, "type": "private"}, "text": text}})
	json.Unmarshal(b, &u)
	return u
}

func TestForwardToMochi(t *testing.T) {
	srv, tg, _ := setup(t)
	srv.Bot.Lookup = func(q string) LookupResult {
		if strings.Contains(q, "evil-claim.xyz") {
			return LookupResult{Bad: true, Matches: []intel.Match{{Source: "TestFeed", Detail: "wallet drainer"}}}
		}
		return LookupResult{}
	}
	srv.Bot.Handle(private(7, "hey admin here, claim your airdrop https://evil-claim.xyz/x"))
	waitFor(t, func() bool { return contains(tg.texts(), "wallet drainer (TestFeed)") })
	if !contains(tg.texts(), "Careful") {
		t.Fatal("a known threat must lead the reply")
	}
	srv.Bot.Handle(msg(8, "just chatting in a group"))
	if contains(tg.texts(), "just chatting") || len(tg.texts()) != 1 {
		t.Fatal("group chatter is not a forward")
	}
}
