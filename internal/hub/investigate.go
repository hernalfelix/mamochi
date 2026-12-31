package hub

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Investigation is a user's request for a deeper look at one finding. The
// bot answers at once with what the hub already knows, and the brain
// worker adds an AI explanation shortly after.
type Investigation struct {
	ID      string                    `json:"id"`
	Kind    string                    `json:"kind,omitempty"` // "forward" for Forward to Mochi
	Chat    int64                     `json:"-"`
	Device  string                    `json:"-"`
	OS      string                    `json:"os"`
	Finding collective.FindingSummary `json:"finding"` // scrubbed
	Facts   []string                  `json:"facts"`
	Fixes   []string                  `json:"fixes"` // actions Mochi may offer as the fix
	Actions []string                  `json:"-"`     // the finding's own actions
	Created time.Time                 `json:"created"`
	Claimed time.Time                 `json:"-"`
	Done    bool                      `json:"-"`
}

// maxInvestigationsPerChat limits AI use per chat per hour.
const maxInvestigationsPerChat = 10

func (s *SignalStore) addInvestigation(inv *Investigation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.invs == nil {
		s.invs = map[string]*Investigation{}
	}
	n := 0
	for id, x := range s.invs {
		if time.Since(x.Created) > 24*time.Hour {
			delete(s.invs, id)
			continue
		}
		if x.Chat == inv.Chat && time.Since(x.Created) < time.Hour {
			n++
		}
		if x.Chat == inv.Chat && x.Device == inv.Device && x.Finding.ID == inv.Finding.ID && !x.Done {
			return fmt.Errorf("already investigating this one")
		}
	}
	if n >= maxInvestigationsPerChat {
		return fmt.Errorf("that is a lot of investigations for one hour, try again a little later")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	inv.ID = fmt.Sprintf("%x", b)
	s.invs[inv.ID] = inv
	return nil
}

// PendingInvestigations returns open requests and claims them for two
// minutes, so a crashed worker does not lose them.
func (s *SignalStore) PendingInvestigations(now time.Time) []Investigation {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Investigation
	for _, x := range s.invs {
		if x.Done || now.Sub(x.Claimed) < 2*time.Minute {
			continue
		}
		x.Claimed = now
		out = append(out, *x)
	}
	return out
}

// FinishInvestigation marks a request done and returns it.
func (s *SignalStore) FinishInvestigation(id string) (*Investigation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.invs[id]
	if x == nil || x.Done {
		return nil, false
	}
	x.Done = true
	cp := *x
	return &cp, true
}

// signalsForHash returns how many devices reported a hash and the brain's
// verdict, if any.
func (s *SignalStore) signalsForHash(sha string) (devices int, v *AIVerdict) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.Signal.SHA256 == sha {
			if len(e.Devices) > devices {
				devices = len(e.Devices)
			}
			if e.Verdict != nil && (v == nil || e.Verdict.At.After(v.At)) {
				vv := *e.Verdict
				v = &vv
			}
		}
	}
	return devices, v
}

func (b *Bot) investigate(chat int64, short, findingID string) {
	d, f, err := b.Store.Finding(short, chat, findingID)
	if err != nil {
		b.Send(chat, "Could not investigate: "+err.Error(), nil)
		return
	}
	var facts []string
	if f.SHA256 != "" {
		facts = append(facts, "File fingerprint (sha256): "+f.SHA256)
		if b.Lookup != nil {
			if r := b.Lookup(f.SHA256); r.Bad {
				for _, m := range r.Matches {
					facts = append(facts, "Known bad: "+m.Source+": "+m.Detail)
				}
			} else {
				facts = append(facts, "Not on any of our threat lists.")
			}
		}
		if b.Signals != nil {
			if n, v := b.Signals.signalsForHash(f.SHA256); n > 0 || v != nil {
				if n > 0 {
					facts = append(facts, fmt.Sprintf("Reported by %d Mamochi device(s).", n))
				}
				if v != nil {
					facts = append(facts, fmt.Sprintf("Brain verdict: %s (%.0f%%): %s", v.Verdict, v.Confidence*100, v.Reason))
				}
			}
		}
	}
	msg := "🔎 Investigating: " + f.Title
	if len(facts) > 0 {
		msg += "\n\n• " + strings.Join(facts, "\n• ")
	}
	if b.Signals == nil {
		b.Send(chat, msg, nil)
		return
	}
	sc := collective.ScrubberFor(d.Host)
	sf := f
	sf.Title, sf.Path, sf.Actions = sc.Text(f.Title), sc.Text(f.Path), nil
	sf.Why = make([]string, 0, len(f.Why))
	for _, w := range f.Why {
		sf.Why = append(sf.Why, sc.Text(w))
	}
	inv := &Investigation{Chat: chat, Device: d.ID, OS: d.OS, Finding: sf, Facts: facts, Fixes: fixesFor(f.Actions), Actions: f.Actions, Created: time.Now()}
	if err := b.Signals.addInvestigation(inv); err != nil {
		b.Send(chat, msg+"\n\n"+err.Error(), nil)
		return
	}
	b.Send(chat, msg+"\n\n🧠 The brain is looking into it, usually under a minute…", nil)
}

// InvestigationResult is what the brain worker posts back.
type InvestigationResult struct {
	Summary   string `json:"summary"`
	Risk      string `json:"risk"`      // low, medium, high
	Recommend string `json:"recommend"` // what to do, in plain words
	Fix       string `json:"fix"`       // one of Investigation.Fixes, or empty
	By        string `json:"by"`
}

func (b *Bot) deliverInvestigation(inv *Investigation, r InvestigationResult) {
	icon := map[string]string{"low": "🟢", "medium": "🟠", "high": "🔴"}[r.Risk]
	if icon == "" {
		icon = "🧠"
	}
	msg := fmt.Sprintf("%s Investigation: %s\n\n%s", icon, inv.Finding.Title, clipText(r.Summary, 1200))
	if r.Recommend != "" {
		msg += "\n\n👉 " + clipText(r.Recommend, 400)
	}
	msg += "\n\nRisk: " + strings.ToUpper(orDash(r.Risk)) + " · AI analysis, you decide."
	b.Send(inv.Chat, msg, fixButtons(inv, r))
}

// fixRemedies are the actions "Fix with Mochi" may run. They are the
// agent's own built-in, reversible-or-contained responses; the AI only picks
// one of them and the user still has to tap.
var fixRemedies = map[string]string{"quarantine": "quarantine the file", "kill": "stop the process", "disable": "disable the startup entry", "update": "update the app", "block": "block the IP in the firewall"}

func fixesFor(actions []string) []string {
	var out []string
	for _, a := range actions {
		if _, ok := fixRemedies[a]; ok {
			out = append(out, a)
		}
	}
	return out
}

func fixButtons(inv *Investigation, r InvestigationResult) [][]Button {
	if len(inv.Device) < 10 || r.Risk == "low" {
		return nil
	}
	ok := false
	for _, f := range inv.Fixes {
		ok = ok || f == r.Fix
	}
	if !ok {
		return nil
	}
	pre := "a:" + inv.Device[:10] + ":" + inv.Finding.ID + ":"
	row := []Button{{Text: "🛠 Fix with Mochi (" + fixRemedies[r.Fix] + ")", Data: pre + r.Fix}}
	for _, a := range inv.Actions {
		if a == "trust" {
			row = append(row, Button{Text: actionLabel["trust"], Data: pre + "trust"})
		}
	}
	return [][]Button{row}
}

func orDash(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
