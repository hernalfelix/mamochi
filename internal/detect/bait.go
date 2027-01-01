package detect

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hernalfelix/mamochi/internal/bait"
	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

// BaitTouched is the category of bait findings. It is not called an
// infostealer, because the user may have opened the file out of curiosity.
const BaitTouched Category = "bait file opened"

var (
	// Search indexers, backup tools and antivirus read every file by design.
	readsEverything = regexp.MustCompile(`(?i)^(tracker-(miner|extract).*|localsearch.*|baloo.*|recollindex|updatedb.*|plocate.*|restic|borg|duplicity|deja-dup.*|timeshift|clamd|clamscan|freshclam)$`)
	systemDirs      = regexp.MustCompile(`(?i)^(/usr/|/bin/|/sbin/|/lib|/opt/|/snap/|/nix/store/|/System/|/Applications/|[a-z]:\\windows\\|[a-z]:\\program files)`)
	scriptRunner    = regexp.MustCompile(`(?i)^(python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php[0-9.]*|lua[0-9.]*|sh|bash|dash|zsh|fish|ksh|pwsh|powershell|java)(\.exe)?$`)
	codingAgent     = regexp.MustCompile(`(?i)(^|[/\\ ])(claude|codex|cursor(-agent)?|windsurf|aider|gemini|goose|opencode|cline|copilot)(\.exe)?( |$)`)
)

// BaitFinding turns a touched bait file into a finding. It returns false for
// programs that read every file by design.
func BaitFinding(t bait.Touch) (Finding, bool) {
	exe := strings.TrimSuffix(t.Exe, " (deleted)")
	name := filepath.Base(exe)
	if exe == "" {
		name = ""
	}
	installed := systemDirs.MatchString(exe)
	if installed && readsEverything.MatchString(name) {
		return Finding{}, false
	}
	file := strings.Join(shortPaths([]string{t.Path}, 1), "")

	if t.PID == 0 || exe == "" {
		f := newBehavior(baseline.BaitTouched, "unknown")
		f.Category, f.Severity = string(BaitTouched), High
		f.Title = "Something opened a bait file"
		f.Why = []string{
			"It opened " + file + ", a fake wallet or key file Mamochi planted. No normal program needs it.",
			"Mamochi could not see which program it was. If it was not you, run: mamochi scan-files",
		}
		f.Actions = []Action{Review}
		return f, true
	}

	script := ""
	if scriptRunner.MatchString(name) {
		for _, a := range t.Args[min(1, len(t.Args)):] {
			if a == "-c" || a == "-e" {
				break // code on the command line, not a file
			}
			if !strings.HasPrefix(a, "-") {
				if strings.ContainsAny(a, `/\.`) && !strings.ContainsAny(a, " \n") {
					script = a
				}
				break
			}
		}
	}
	parent, chain, agent := "", []string{}, ""
	procs := append([]bait.Proc{{Name: name, Exe: exe, Cmdline: strings.Join(t.Args, " ")}}, t.Parents...)
	for i, p := range procs {
		if i == 1 {
			parent = p.Name
		}
		if i > 0 && i < 5 {
			chain = append(chain, p.Name)
		}
		if agent != "" {
			continue
		}
		if m := codingAgent.FindStringSubmatch(p.Name); m != nil {
			agent = m[2]
		} else if m := codingAgent.FindStringSubmatch(p.Exe); m != nil {
			agent = m[2]
		} else if sig, ok := Match(sensor.Process{Name: p.Name, Exe: p.Exe, Cmdline: p.Cmdline}); ok && (sig.Category == AgentFramework || sig.Category == LLMRuntime) {
			agent = sig.Name
		}
	}

	// The key includes the script and the parent, so trusting one script
	// does not trust everything Python ever runs.
	f := newBehavior(baseline.BaitTouched, exe+"|"+script+"|"+parent)
	f.Category, f.Severity = string(BaitTouched), High
	f.PID, f.Started, f.Path = t.PID, t.Started, t.Exe
	f.Title = name + " opened a bait file"
	f.Why = []string{"It opened " + file + ", a fake wallet or key file Mamochi planted. No normal program needs it, but password and wallet stealers look for exactly this."}
	if agent != "" {
		f.Title = "An AI agent (" + agent + ") opened a bait file"
		f.Why = append(f.Why, "It was started by an AI agent. An agent looking at wallet files may have been given bad instructions, for example hidden in a web page or a README.")
	}
	if script != "" {
		f.Why = append(f.Why, "It was running the script "+strings.Join(shortPaths([]string{script}, 1), "")+".")
	}
	if len(chain) > 0 {
		f.Why = append(f.Why, "Started by: "+strings.Join(chain, " ← ")+".")
	}
	if tempDirs.MatchString(exe) || tempDirs.MatchString(script) || strings.HasSuffix(t.Exe, " (deleted)") {
		f.Severity = Critical
		f.Why = append(f.Why, "It runs from a temporary or download folder, or its file is already deleted.")
	}
	f.Actions = []Action{Trust, Kill}
	if !installed && !scriptRunner.MatchString(name) {
		f.Actions = append(f.Actions, Quarantine)
	}
	f.Actions = append(f.Actions, Review)
	return f, true
}
