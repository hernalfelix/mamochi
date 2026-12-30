// Command mamochi is the guardian that lives on your computer.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/dashboard"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/guard"
	"github.com/hernalfelix/mamochi/internal/respond"
	"github.com/hernalfelix/mamochi/internal/state"
	"github.com/hernalfelix/mamochi/internal/telegram"
)

var version = "0.1.0-dev"

const usage = `Mamochi %s, a small guardian for your computer.

Usage:
  mamochi scan [--json]          look once and report what changed
  mamochi watch                  keep watching; alerts go to Telegram if paired
  mamochi status                 how your Mochi feels
  mamochi findings               list open findings
  mamochi trust ID               accept a finding as normal
  mamochi quarantine ID          move the file away (reversible)
  mamochi kill ID                stop the process
  mamochi disable ID             turn off a startup entry (reversible)
  mamochi vault                  list quarantined items
  mamochi restore VAULT_ID       put a quarantined item back
  mamochi dashboard [--addr A]   open the local dashboard (127.0.0.1 only)
  mamochi telegram setup TOKEN   use your own bot from @BotFather
  mamochi telegram pair          get a one-time code to pair your chat
  mamochi collective [--hub URL] [--share=true|false] [--pull]
  mamochi forget                 delete what Mamochi learned and start over

State folder: %s (set MAMOCHI_HOME to change)
`

func main() {
	dir := state.Default()
	if len(os.Args) < 2 {
		fmt.Printf(usage, version, dir)
		return
	}
	g, err := guard.Open(dir)
	if err != nil {
		die(err)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "print the report as JSON")
		fs.Parse(args)
		r, err := g.Scan()
		if err != nil {
			die(err)
		}
		if *asJSON {
			printJSON(r)
			return
		}
		printReport(r)
	case "watch":
		watch(g)
	case "status":
		r, err := g.Dir.LoadReport()
		if err != nil {
			fmt.Println("(=^･ω･^=) No scan yet. Run: mamochi scan")
			return
		}
		m := guard.MoodOf(r)
		fmt.Printf("%s  %s · level %d\n%s\nLast scan %s on %s · %d open finding(s) · collective knows %d bad file(s)\n", m.Face, m.State, m.Level, m.Line, guard.Since(r.At), r.Host, len(r.Findings), g.Intel.Known())
	case "findings":
		r, _ := g.Dir.LoadReport()
		printFindings(r.Findings)
	case "trust", "quarantine", "kill", "disable":
		if len(args) != 1 {
			die(fmt.Errorf("usage: mamochi %s ID", cmd))
		}
		msg, err := g.Act(args[0], detect.Action(cmd))
		if err != nil {
			die(err)
		}
		fmt.Println(msg)
	case "vault":
		rs, err := respond.Vault{Dir: g.Dir.Vault()}.List()
		if err != nil {
			die(err)
		}
		if len(rs) == 0 {
			fmt.Println("The quarantine is empty.")
		}
		for _, r := range rs {
			fmt.Printf("%s  %s  %s\n    from %s\n", r.ID, r.At.Local().Format("2006-01-02 15:04"), r.Reason, r.Original)
		}
	case "restore":
		if len(args) != 1 {
			die(fmt.Errorf("usage: mamochi restore VAULT_ID"))
		}
		r, err := respond.Vault{Dir: g.Dir.Vault()}.Restore(args[0])
		if err != nil {
			die(err)
		}
		fmt.Println("Restored", r.Original)
	case "dashboard":
		fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
		addr := fs.String("addr", "127.0.0.1:7313", "listen address (loopback only)")
		fs.Parse(args)
		serveDashboard(g, *addr)
	case "telegram":
		telegramCmd(g, args)
	case "collective":
		collectiveCmd(g, args)
	case "forget":
		if err := os.Remove(g.Dir.Baseline()); err != nil && !os.IsNotExist(err) {
			die(err)
		}
		fmt.Println("Forgot this device. The next scans will learn again.")
	case "version", "--version", "-v":
		fmt.Println("mamochi", version)
	default:
		fmt.Printf(usage, version, dir)
		os.Exit(2)
	}
}

func watch(g *guard.Guard) {
	every := time.Duration(g.Config.IntervalSeconds) * time.Second
	if every < 10*time.Second {
		every = 10 * time.Second
	}
	var bot *telegram.Bot
	if g.Config.TelegramToken != "" {
		bot, _ = telegram.New(g)
	}
	stop := make(chan struct{})
	if bot != nil {
		go bot.Poll(stop)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	notified := map[string]bool{}
	fmt.Printf("(=^･ω･^=) Watching every %s. Ctrl+C to stop.\n", every)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if g.Config.HubURL != "" {
			_, _ = g.Intel.Pull()
		}
		r, err := g.Scan()
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan:", err)
		} else {
			m := guard.MoodOf(r)
			fmt.Printf("[%s] %s %s (%d finding(s))\n", time.Now().Format("15:04:05"), m.Face, m.Line, len(r.Findings))
			if bot != nil {
				bot.Notify(r, notified)
			}
			_ = g.Share(r)
		}
		select {
		case <-tick.C:
		case <-sig:
			close(stop)
			fmt.Println("\n(=^･ω･^=) Bye for now.")
			return
		}
	}
}

func serveDashboard(g *guard.Guard, addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		die(err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		die(fmt.Errorf("the dashboard only listens on this computer (127.0.0.1 or ::1)"))
	}
	d := dashboard.New(g)
	fmt.Printf("(=^‿^=) Dashboard: http://%s/#t=%s\n", addr, d.Token)
	srv := &http.Server{Addr: addr, Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second}
	die(srv.ListenAndServe())
}

func telegramCmd(g *guard.Guard, args []string) {
	if len(args) == 0 {
		die(fmt.Errorf("usage: mamochi telegram setup TOKEN | pair | off"))
	}
	switch args[0] {
	case "setup":
		if len(args) != 2 {
			die(fmt.Errorf("usage: mamochi telegram setup TOKEN"))
		}
		g.Config.TelegramToken, g.Config.TelegramChat = strings.TrimSpace(args[1]), 0
		if err := g.Dir.SaveConfig(g.Config); err != nil {
			die(err)
		}
		fmt.Println("Bot token saved. Now run: mamochi telegram pair")
	case "pair":
		code, err := telegram.NewPairCode(g)
		if err != nil {
			die(err)
		}
		fmt.Printf("Send this to your bot in Telegram:  /pair %s\nThen keep 'mamochi watch' running.\n", code)
	case "off":
		g.Config.TelegramToken, g.Config.TelegramChat, g.Config.PairCode = "", 0, ""
		if err := g.Dir.SaveConfig(g.Config); err != nil {
			die(err)
		}
		fmt.Println("Telegram turned off.")
	default:
		die(fmt.Errorf("unknown telegram command %q", args[0]))
	}
}

func collectiveCmd(g *guard.Guard, args []string) {
	fs := flag.NewFlagSet("collective", flag.ExitOnError)
	hub := fs.String("hub", g.Config.HubURL, "collective hub URL (empty turns it off)")
	share := fs.Bool("share", g.Config.ShareSightings, "share hashes of new programs and downloads")
	pull := fs.Bool("pull", false, "download the latest feed now")
	fs.Parse(args)
	g.Config.HubURL, g.Config.ShareSightings = strings.TrimRight(*hub, "/"), *share
	if err := g.Dir.SaveConfig(g.Config); err != nil {
		die(err)
	}
	g.Intel.Hub = g.Config.HubURL
	if *pull {
		f, err := g.Intel.Pull()
		if err != nil {
			die(err)
		}
		fmt.Printf("Feed %s: %d bad file(s), %d possible swarm(s), root %s\n", f.Generated.Format(time.RFC3339), len(f.Malicious), len(f.Swarms), f.Root[:16])
	}
	fmt.Printf("Collective hub: %s · sharing sightings: %v · known bad files: %d\n", orNone(g.Config.HubURL), g.Config.ShareSightings, g.Intel.Known())
}

func printReport(r state.Report) {
	m := guard.MoodOf(r)
	w := r.Watched
	fmt.Printf("%s  %s\n%s\n", m.Face, m.State, m.Line)
	fmt.Printf("Watched %d programs, %d open ports, %d startup entries, %d protected files, %d downloads, %d AI connections.\n",
		w["programs"], w["listeners"], w["autoruns"], w["files"], w["downloads"], w["aiEgress"])
	if r.Learning {
		fmt.Printf("Learning: scan %d of 3.\n", r.Scans)
	}
	for _, e := range r.Errors {
		fmt.Println("note:", e)
	}
	printFindings(r.Findings)
}

func printFindings(fs []detect.Finding) {
	for _, f := range fs {
		fmt.Printf("\n[%s] %s  %s\n", strings.ToUpper(f.Severity.String()), f.ID, f.Title)
		for _, w := range f.Why {
			fmt.Println("  -", w)
		}
		if f.Path != "" {
			fmt.Println("  ", f.Path)
		}
		acts := make([]string, len(f.Actions))
		for i, a := range f.Actions {
			acts[i] = string(a)
		}
		fmt.Printf("  options: %s\n", strings.Join(acts, ", "))
	}
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func orNone(s string) string {
	if s == "" {
		return "off"
	}
	return s
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "mamochi:", err)
	os.Exit(1)
}
