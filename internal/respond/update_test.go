package respond

import "testing"

func TestPlanUpdate(t *testing.T) {
	p, err := PlanUpdate("dpkg", "google-chrome-stable")
	if err != nil || !p.NeedRoot || p.Steps[1][len(p.Steps[1])-1] != "google-chrome-stable" {
		t.Fatalf("dpkg plan: %+v %v", p, err)
	}
	if p, err := PlanUpdate("windows", "Google Chrome"); err != nil || p.NeedRoot || p.Steps[0][0] != "winget" {
		t.Fatalf("windows plan: %+v %v", p, err)
	}
	for _, bad := range []string{"-oAPT::Update=x", "a;rm -rf /", "", "a b"} {
		if _, err := PlanUpdate("dpkg", bad); err == nil {
			t.Fatalf("must refuse %q", bad)
		}
	}
	if _, err := PlanUpdate("windows", `x" & calc`); err == nil {
		t.Fatal("must refuse odd windows names")
	}
	if _, err := PlanUpdate("mac", "Google Chrome"); err == nil {
		t.Fatal("mac apps update themselves")
	}
}
