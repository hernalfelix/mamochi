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

	"github.com/hernalfelix/mamochi/internal/collective"
	"github.com/hernalfelix/mamochi/internal/dashboard"
	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/guard"
	"github.com/hernalfelix/mamochi/internal/respond"
	"github.com/hernalfelix/mamochi/internal/state"
)

var version = "0.4.1"

// defaultHub is the hub used when the user has not set one. Release builds
// set it with -ldflags "-X main.defaultHub=https://...".
var defaultHub = ""

const usage = `Mamochi %s, your decentralized guardian against rogue AI and malware.

Usage:
  mamochi                        start watching (same as: mamochi watch)
  mamochi scan [--json]          look once and report what changed
  mamochi watch                  keep watching; alerts go to Telegram if linked
  mamochi scan-files [PATH...]   antivirus scan (default: downloads, desktop, temp, startup)
  mamochi check THING            check a link, domain, IP, wallet address or file
  mamochi protect FOLDER         watch every file in a folder for changes (file integrity)
  mamochi unprotect FOLDER       stop protecting a folder
  mamochi bait on|off|status     fake wallet files that catch stealers and rogue AI agents
  mamochi install                start Mamochi automatically when you log in
  mamochi uninstall              remove the automatic start
  mamochi intel                  update and show the trusted threat intel
  mamochi link                   connect this computer to your Telegram
  mamochi name NAME              how this computer is called in Telegram
  mamochi status                 how your Mochi feels
  mamochi findings               list open findings
  mamochi trust ID               accept a finding as normal
  mamochi quarantine ID          move the file away (reversible)
  mamochi kill ID                stop the process
  mamochi disable ID             turn off a startup entry (reversible)
  mamochi vault                  list quarantined items
  mamochi restore VAULT_ID       put a quarantined item back
  mamochi dashboard [--addr A]   open the local dashboard (127.0.0.1 only)
  mamochi collective [--hub URL] [--share=true|false] [--pull]
  mamochi offline                disconnect from the hub (no network at all)
  mamochi forget                 delete what Mamochi learned and start over

State folder: %s (set MAMOCHI_HOME to change)
`

func main() {
	dir := state.Default()
	if len(os.Args) >= 2 && (os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Printf(usage, version, dir)
		return
	}
	if len(os.Args) < 2 {
		// Started without a command, for example by double-clicking:
		// start watching right away.
		os.Args = append(os.Args, "watch")
		fmt.Printf("Mamochi %s. Run \"mamochi help\" for all commands.\n", version)
	}
	g, err := guard.Open(dir)
	if err != nil {
		die(err)
	}
	if g.Config.HubURL == "" && defaultHub != "" && !g.Config.Offline {
		g.Config.HubURL = defaultHub
		g.Intel.Hub = defaultHub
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
	case "link":
		linkCmd(g)
	case "offline":
		g.Config.HubURL, g.Config.ShareSightings, g.Config.Offline = "", false, true
		if err := g.Dir.SaveConfig(g.Config); err != nil {
			die(err)
		}
		fmt.Println("Mamochi is offline now. It keeps protecting this computer without any network.")
	case "collective":
		collectiveCmd(g, args)
	case "scan-files", "av":
		scanFilesCmd(g, args)
	case "check":
		checkCmd(g, args)
	case "protect":
		if len(args) != 1 {
			die(fmt.Errorf("usage: mamochi protect FOLDER"))
		}
		n, err := g.Protect(args[0])
		if err != nil {
			die(err)
		}
		fmt.Printf("(=^‿^=) Protecting %d file(s) in %s. Any change, new file or deletion will be reported.\n", n, args[0])
	case "unprotect":
		if len(args) != 1 {
			die(fmt.Errorf("usage: mamochi unprotect FOLDER"))
		}
		if err := g.Unprotect(args[0]); err != nil {
			die(err)
		}
		fmt.Println("No longer protecting", args[0])
	case "protected":
		if len(g.Config.ProtectedDirs) == 0 {
			fmt.Println("No protected folders. Add one with: mamochi protect FOLDER")
		}
		for _, d := range g.Config.ProtectedDirs {
			fmt.Println(d)
		}
	case "bait":
		baitCmd(g, args)
	case "install":
		exe, err := os.Executable()
		if err != nil {
			die(err)
		}
		where, err := installAutostart(exe)
		if err != nil {
			die(err)
		}
		fmt.Printf("(=^‿^=) Mamochi will start by itself when you log in (%s).\nRemove it any time with: mamochi uninstall\n", where)
	case "uninstall":
		if err := uninstallAutostart(); err != nil {
			die(err)
		}
		fmt.Println("Automatic start removed. Mamochi's files are in", g.Dir, "if you want to delete them too.")
	case "intel":
		intelCmd(g)
	case "name":
		name := strings.TrimSpace(strings.Join(args, " "))
		if len(name) > 40 {
			die(fmt.Errorf("keep the name under 40 characters"))
		}
		g.Config.Name = name
		if err := g.Dir.SaveConfig(g.Config); err != nil {
			die(err)
		}
		if name == "" {
			fmt.Println("This device will show its host name again.")
		} else {
			fmt.Printf("(=^‿^=) This device is now called %q in Telegram.\n", name)
		}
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
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	online := g.Config.HubURL != ""
	where := "offline"
	if online {
		where = "connected to " + g.Config.HubURL
	}
	fmt.Printf("(=^･ω･^=) Watching every %s, %s. Ctrl+C to stop.\n", every, where)

	var (
		last    state.Report
		linked  bool
		results []collective.CommandResult
		// After something needs the user, check in every couple of seconds
		// for a while so a tap in Telegram acts right away.
		hotUntil time.Time
		beatAt   time.Time
	)
	beat := func() {
		if !online || last.At.IsZero() {
			return
		}
		beatAt = time.Now()
		reply, err := g.Intel.Beat(g.Heartbeat(last, version, linked, results))
		if err != nil {
			fmt.Fprintln(os.Stderr, "hub:", err)
			return
		}
		results = nil
		if reply.Linked != linked {
			linked = reply.Linked
			if linked {
				fmt.Println("(=^‿^=) Linked to Telegram. Alerts will show up in your chat.")
			}
			if r, err := g.Intel.Beat(g.Heartbeat(last, version, linked, nil)); err == nil {
				reply.Commands = append(reply.Commands, r.Commands...)
			}
		}
		if len(reply.Commands) > 0 {
			results = g.Run(reply.Commands)
			for _, r := range results {
				fmt.Printf("[%s] telegram action: %s\n", time.Now().Format("15:04:05"), r.Message)
			}
			last, _ = g.Dir.LoadReport()
			if _, err := g.Intel.Beat(g.Heartbeat(last, version, linked, results)); err == nil {
				results = nil
			}
		}
	}
	var intelAt time.Time
	scan := func() {
		if online {
			_, _ = g.Intel.Pull()
			if time.Since(intelAt) > time.Hour {
				if changed, err := g.Intel.PullIntel(); err == nil {
					intelAt = time.Now()
					if changed {
						fmt.Printf("[%s] threat intel updated: %d indicators\n", time.Now().Format("15:04:05"), g.Intel.IntelSize())
					}
				}
			}
		}
		r, err := g.Scan()
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan:", err)
			return
		}
		if len(r.Findings) > len(last.Findings) {
			hotUntil = time.Now().Add(2 * time.Minute)
		}
		last = r
		m := guard.MoodOf(r)
		fmt.Printf("[%s] %s %s (%d finding(s))\n", time.Now().Format("15:04:05"), m.Face, m.Line, len(r.Findings))
		_ = g.Share(r)
		_, _ = g.ShareSignals(r)
	}

	scan()
	beat()
	rt := g.NewRealtime()
	rt.Poll(time.Now())
	fmt.Printf("(=^･ω･^=) Real-time protection on for %s\n", strings.Join(rt.Dirs, ", "))
	bw := g.NewBaitWatch()
	syncBait := func() {
		if !bw.Sync() {
			return
		}
		switch {
		case bw.Err != nil:
			fmt.Fprintln(os.Stderr, "bait:", bw.Err)
		case bw.Files > 0:
			fmt.Printf("(=^･ω･^=) Watching %d bait file(s).\n", bw.Files)
		}
	}
	syncBait()
	scanT := time.NewTicker(every)
	beatT := time.NewTicker(2 * time.Second)
	rtT := time.NewTicker(time.Second)
	defer scanT.Stop()
	defer beatT.Stop()
	defer rtT.Stop()
	for {
		select {
		case t, ok := <-bw.Touches():
			if !ok {
				bw.Ended()
				continue
			}
			if f, alert := g.BaitTouched(t); alert {
				fmt.Printf("[%s] (=`ω´=) %s %s\n", time.Now().Format("15:04:05"), strings.ToUpper(f.Severity.String()), f.Title)
				for _, w := range f.Why {
					fmt.Printf("           %s\n", w)
				}
				if r, err := g.Dir.LoadReport(); err == nil {
					last = r
				}
				hotUntil = time.Now().Add(2 * time.Minute)
				beat()
			}
		case <-rtT.C:
			syncBait()
			if fs := rt.Poll(time.Now()); len(fs) > 0 {
				for _, f := range fs {
					fmt.Printf("[%s] (=`ω´=) %s caught the moment it landed: %s\n", time.Now().Format("15:04:05"), strings.ToUpper(f.Severity.String()), f.Title)
					for _, w := range f.Why {
						fmt.Printf("           %s\n", w)
					}
				}
				last, _ = g.Dir.LoadReport()
				hotUntil = time.Now().Add(2 * time.Minute)
				beat() // alert right away
			}
		case <-scanT.C:
			scan()
			beat()
		case now := <-beatT.C:
			if now.Sub(beatAt) >= 10*time.Second || now.Before(hotUntil) {
				beat()
			}
		case <-sig:
			fmt.Println("\n(=^･ω･^=) Bye for now.")
			return
		}
	}
}

func linkCmd(g *guard.Guard) {
	if g.Config.HubURL == "" {
		die(fmt.Errorf("no hub set. Run: mamochi collective --hub URL"))
	}
	l, err := g.Intel.LinkCode()
	if err != nil {
		die(err)
	}
	fmt.Printf("(=^･ω･^=) Open Telegram and send this to @%s:\n\n    /link %s\n\nOr open: https://t.me/%s?start=%s\nThe code works once and expires at %s. Keep 'mamochi watch' running.\n",
		l.Bot, l.Code, l.Bot, l.Code, l.Expires.Local().Format("15:04"))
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

func collectiveCmd(g *guard.Guard, args []string) {
	fs := flag.NewFlagSet("collective", flag.ExitOnError)
	hub := fs.String("hub", g.Config.HubURL, "collective hub URL (empty turns it off)")
	share := fs.Bool("share", g.Config.ShareSightings, "share hashes of new programs and downloads, and scrubbed, encrypted signals for the collective AI")
	pull := fs.Bool("pull", false, "download the latest feed now")
	fs.Parse(args)
	g.Config.HubURL, g.Config.ShareSightings = strings.TrimRight(*hub, "/"), *share
	g.Config.Offline = g.Config.HubURL == ""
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
