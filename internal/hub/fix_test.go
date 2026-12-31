package hub

import (
	"testing"

	"github.com/hernalfelix/mamochi/internal/collective"
)

func TestFixButtons(t *testing.T) {
	inv := &Investigation{Device: "0123456789abcdef", Finding: collective.FindingSummary{ID: "f1"},
		Actions: []string{"trust", "kill", "quarantine"}}
	inv.Fixes = fixesFor(inv.Actions)
	if len(inv.Fixes) != 2 {
		t.Fatalf("trust is never a fix: %v", inv.Fixes)
	}
	b := fixButtons(inv, InvestigationResult{Risk: "high", Fix: "quarantine"})
	if len(b) != 1 || b[0][0].Data != "a:0123456789:f1:quarantine" || b[0][1].Data != "a:0123456789:f1:trust" {
		t.Fatalf("fix row: %+v", b)
	}
	for _, r := range []InvestigationResult{{Risk: "low", Fix: "kill"}, {Risk: "high", Fix: "disable"}, {Risk: "high", Fix: "rm -rf /"}, {Risk: "high"}} {
		if fixButtons(inv, r) != nil {
			t.Fatalf("no fix button for %+v", r)
		}
	}
}
