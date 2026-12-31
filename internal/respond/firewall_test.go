package respond

import (
	"strings"
	"testing"
)

func TestFirewallPlan(t *testing.T) {
	steps, err := FirewallPlan("linux", "172.202.73.100", false)
	if err != nil || len(steps) != 5 || strings.Join(steps[3], " ") != "iptables -A MAMOCHI -s 172.202.73.100 -j DROP" {
		t.Fatalf("linux plan: %v %v", steps, err)
	}
	if steps, _ := FirewallPlan("linux", "2001:db8::1", true); steps[0][0] != "ip6tables" || steps[0][1] != "-D" {
		t.Fatalf("v6 removal: %v", steps)
	}
	if steps, _ := FirewallPlan("windows", "8.8.4.4", false); !strings.Contains(strings.Join(steps[1], " "), "dir=out action=block remoteip=8.8.4.4") {
		t.Fatalf("windows plan: %v", steps)
	}
	for _, bad := range []string{"192.168.1.1", "127.0.0.1", "10.1.2.3", "::1", "0.0.0.0", "1.2.3.4; rm -rf /", "evil.com"} {
		if _, err := FirewallPlan("linux", bad, false); err == nil {
			t.Fatalf("must refuse %q", bad)
		}
	}
	if _, err := FirewallPlan("darwin", "8.8.4.4", false); err == nil {
		t.Fatal("macOS is not supported yet")
	}
}
