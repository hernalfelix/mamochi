package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hernalfelix/mamochi/internal/guard"
	"github.com/hernalfelix/mamochi/internal/scan"
)

func scanFilesCmd(g *guard.Guard, roots []string) {
	if g.Config.HubURL != "" {
		_, _ = g.Intel.PullIntel()
		_, _ = g.Intel.Pull()
	}
	if len(roots) == 0 {
		roots = scan.DefaultRoots()
	}
	fmt.Printf("(=･ω･=) Scanning %s\n", strings.Join(roots, ", "))
	fmt.Printf("Checking against %d built-in signatures and %d threat intel indicators.\n", len(scan.Rules), g.Intel.IntelSize())
	tty := isTerminal()
	found, n, err := g.ScanFiles(roots, func(count int, current string) {
		if tty && current != "" {
			name := filepath.Base(current)
			if len(name) > 40 {
				name = name[:40]
			}
			fmt.Printf("\\r  %d files · %-42s", count, name)
		}
	})
	if tty {
		fmt.Print("\\r" + strings.Repeat(" ", 64) + "\\r")
	}
	if err != nil {
		die(err)
	}
	fmt.Printf("Scanned %d file(s).\n", n)
	if len(found) == 0 {
		fmt.Println("(=^‿^=) Nothing malicious found.")
		return
	}
	fmt.Printf("(=`ω´=) Found %d file(s):\n", len(found))
	printFindings(found)
	fmt.Println("\nQuarantine with: mamochi quarantine ID   (reversible, see: mamochi vault)")
}

func checkCmd(g *guard.Guard, args []string) {
	if len(args) != 1 {
		die(fmt.Errorf("usage: mamochi check LINK|DOMAIN|IP|WALLET|FILE"))
	}
	q := args[0]
	if st, err := os.Stat(q); err == nil && !st.IsDir() {
		if g.Config.HubURL != "" {
			_, _ = g.Intel.PullIntel()
		}
		r, err := scan.File(q, g.Intel, scan.Options{})
		if err != nil {
			die(err)
		}
		fmt.Printf("%s\nsha256 %s\n", q, r.SHA256)
		if len(r.Hits) == 0 {
			fmt.Println("(=^‿^=) No known threat in this file.")
			return
		}
		for _, h := range r.Hits {
			fmt.Printf("  [%s] %s (%s)\n", strings.ToUpper(h.Severity.String()), h.Why, h.Rule)
		}
		return
	}
	if g.Config.HubURL == "" {
		die(fmt.Errorf("checking links and addresses needs the hub; this Mamochi is offline"))
	}
	res, err := g.Intel.Lookup(q)
	if err != nil {
		die(err)
	}
	if !res.Bad {
		fmt.Printf("(=^‿^=) %s is not on any list Mamochi follows (%s). That is not a guarantee: new scams appear every hour.\n", q, res.Kind)
		return
	}
	fmt.Printf("(=`ω´=) %s is a known threat:\n", q)
	for _, m := range res.Matches {
		fmt.Printf("  - %s (%s)\n", m.Detail, m.Source)
	}
}

func intelCmd(g *guard.Guard) {
	if g.Config.HubURL == "" {
		fmt.Printf("Offline. Cached indicators: %d\n", g.Intel.IntelSize())
		return
	}
	changed, err := g.Intel.PullIntel()
	if err != nil {
		die(err)
	}
	state := "already up to date"
	if changed {
		state = "updated"
	}
	fmt.Printf("Threat intel %s: %d indicators (botnet servers, attackers, hijacked networks, malware hashes).\n", state, g.Intel.IntelSize())
	fmt.Println("Phishing and scam sites are checked on demand without revealing which site: mamochi check LINK")
}

func isTerminal() bool {
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
