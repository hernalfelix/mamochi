package main

import (
	"fmt"
	"os"

	"github.com/hernalfelix/mamochi/internal/bait"
	"github.com/hernalfelix/mamochi/internal/guard"
)

func baitCmd(g *guard.Guard, args []string) {
	set := g.BaitSet()
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "on":
		home, err := os.UserHomeDir()
		if err != nil {
			die(err)
		}
		ps, err := set.Plant(home)
		if err != nil {
			die(err)
		}
		if err := canWatch(ps); err != nil {
			_, _ = set.Remove()
			die(fmt.Errorf("bait stays off: %w", err))
		}
		fmt.Printf("(=^‿^=) Planted %d bait file(s):\n", len(ps))
		for _, p := range ps {
			fmt.Println("  ", p.Path)
		}
		fmt.Println("They look like wallets and keys but hold nothing real. Never store or send money to them.")
		fmt.Println("Keep 'mamochi watch' running: it alerts you when a program opens one. Turn off with: mamochi bait off")
	case "off":
		kept, err := set.Remove()
		if err != nil {
			die(err)
		}
		fmt.Println("Bait is off and the bait files are gone.")
		for _, p := range kept {
			fmt.Println("  left alone because it was changed:", p)
		}
	case "status":
		ps, err := set.Load()
		if err != nil {
			die(err)
		}
		if len(ps) == 0 {
			fmt.Println("Bait is off. Turn on with: mamochi bait on")
			return
		}
		fmt.Println("Bait is on. Opening one of these files triggers an alert:")
		for _, p := range ps {
			state := ""
			if _, err := os.Lstat(p.Path); err != nil {
				state = "  (missing; run 'mamochi bait on' to plant it again)"
			}
			fmt.Println("  ", p.Path+state)
		}
	default:
		die(fmt.Errorf("usage: mamochi bait on|off|status"))
	}
}

// canWatch tests whether this system can report reads at all.
func canWatch(ps []bait.Planted) error {
	stop := make(chan struct{})
	paths := make([]string, len(ps))
	for i, p := range ps {
		paths[i] = p.Path
	}
	c, err := bait.Watch(paths, stop)
	if err != nil {
		return err
	}
	close(stop)
	for range c { // wait until the files are free again
	}
	return nil
}
