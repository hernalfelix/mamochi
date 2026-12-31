package respond

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Firewall blocking: Mamochi drops all traffic to and from one attacker IP.
// Rules live in a dedicated chain (Linux) or named rules (Windows), are
// recorded in the vault and come off again with `mamochi restore ID`.

const fwChain = "MAMOCHI"

// blockable refuses addresses that would cut the user off their own
// network or the internet's plumbing.
func blockable(ip string) (net.IP, error) {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return nil, fmt.Errorf("%q is not an IP address", ip)
	}
	if p.IsLoopback() || p.IsPrivate() || p.IsUnspecified() || p.IsLinkLocalUnicast() || p.IsMulticast() {
		return nil, fmt.Errorf("%s is a local address; Mamochi will not block it", p)
	}
	return p, nil
}

// FirewallPlan lists the commands that add (or remove) a block.
func FirewallPlan(goos, ip string, remove bool) ([][]string, error) {
	p, err := blockable(ip)
	if err != nil {
		return nil, err
	}
	s := p.String()
	switch goos {
	case "linux":
		bin := "iptables"
		if p.To4() == nil {
			bin = "ip6tables"
		}
		op := "-A"
		if remove {
			op = "-D"
		}
		steps := [][]string{{bin, op, fwChain, "-s", s, "-j", "DROP"}, {bin, op, fwChain, "-d", s, "-j", "DROP"}}
		if !remove {
			steps = append([][]string{{bin, "-N", fwChain}, {bin, "-I", "INPUT", "-j", fwChain}, {bin, "-I", "OUTPUT", "-j", fwChain}}, steps...)
		}
		return steps, nil
	case "windows":
		name := "name=Mamochi block " + s
		if remove {
			return [][]string{{"netsh", "advfirewall", "firewall", "delete", "rule", name}}, nil
		}
		return [][]string{
			{"netsh", "advfirewall", "firewall", "add", "rule", name, "dir=in", "action=block", "remoteip=" + s},
			{"netsh", "advfirewall", "firewall", "add", "rule", name, "dir=out", "action=block", "remoteip=" + s},
		}, nil
	}
	return nil, fmt.Errorf("blocking IPs is not available on this system yet")
}

func isAdmin() bool {
	if runtime.GOOS == "windows" {
		return exec.Command("net", "session").Run() == nil
	}
	return os.Geteuid() == 0
}

// Block adds the firewall rules and records them in the vault.
func (v Vault) Block(ip, reason string) (Record, error) {
	steps, err := FirewallPlan(runtime.GOOS, ip, false)
	if err != nil {
		return Record{}, err
	}
	if !isAdmin() {
		return Record{}, fmt.Errorf("blocking needs admin rights. Run: %s", manual(steps))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, s := range steps {
		if runtime.GOOS == "linux" && (s[1] == "-N" || s[1] == "-I") && fwReady(ctx, s) {
			continue // chain or jump already in place
		}
		if out, err := exec.CommandContext(ctx, s[0], s[1:]...).CombinedOutput(); err != nil {
			return Record{}, fmt.Errorf("firewall: %v: %s", err, tail(string(out), 200))
		}
	}
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return Record{}, err
	}
	p, _ := blockable(ip)
	r := Record{ID: fmt.Sprintf("%d", time.Now().UnixNano()), Original: p.String(), Stored: "firewall", Reason: reason, At: time.Now().UTC(), Kind: "block"}
	rs, _ := v.List()
	return r, v.save(append(rs, r))
}

// fwReady reports whether a chain-setup step is already done.
func fwReady(ctx context.Context, s []string) bool {
	if s[1] == "-N" {
		return exec.CommandContext(ctx, s[0], "-L", fwChain, "-n").Run() == nil
	}
	return exec.CommandContext(ctx, s[0], "-C", s[2], "-j", fwChain).Run() == nil
}

func unblock(r Record) error {
	steps, err := FirewallPlan(runtime.GOOS, r.Original, true)
	if err != nil {
		return err
	}
	if !isAdmin() {
		return fmt.Errorf("unblocking needs admin rights. Run: %s", manual(steps))
	}
	for _, s := range steps {
		_ = exec.Command(s[0], s[1:]...).Run() // a rule removed by hand is fine
	}
	return nil
}

func manual(steps [][]string) string {
	out := make([]string, len(steps))
	for i, s := range steps {
		q := make([]string, len(s))
		for j, a := range s {
			if strings.Contains(a, " ") {
				a = `"` + a + `"`
			}
			q[j] = a
		}
		pre := "sudo "
		if runtime.GOOS == "windows" {
			pre = ""
		}
		out[i] = pre + strings.Join(q, " ")
	}
	return strings.Join(out, " && ")
}
