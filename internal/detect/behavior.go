package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

var (
	shellName = regexp.MustCompile(`(?i)^(sh|bash|dash|zsh|fish|ksh|cmd|powershell|pwsh)(\.exe)?$`)
	minerCmd  = regexp.MustCompile(`(?i)(stratum\+(tcp|ssl|tls)://|--donate-level|\bxmrig\b|cryptonight|randomx|nicehash|minexmr|nanopool\.org|2miners|supportxmr|moneroocean)`)
	revShell  = regexp.MustCompile(`(?i)(bash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|\bnc(at)?\b[^|]*\s-e\s+/bin/(ba)?sh|socat\s+.*exec:.*(bash|sh)|python[0-9.]*\s+-c\s+.*socket.*(pty\.spawn|subprocess)|new-object\s+system\.net\.sockets\.tcpclient)`)
)

// ShellBurst is how many shells one parent may run at once before Mamochi
// calls it machine-speed behaviour.
const ShellBurst = 6

// Behavior looks at a whole snapshot for things that are dangerous no
// matter what the baseline says: connections to known command servers,
// AI agents running shells, credential theft, miners and reverse shells.
// Findings the user trusted are left out.
func Behavior(s sensor.Snapshot, intel Intel, trusted map[string]string) []Finding {
	if intel == nil {
		intel = NoIntel{}
	}
	var out []Finding
	add := func(f Finding) {
		if _, ok := trusted[f.ID]; ok {
			return
		}
		out = append(out, f)
	}

	byPID := make(map[int32]sensor.Process, len(s.Processes))
	for _, p := range s.Processes {
		byPID[p.PID] = p
	}

	// Known-bad internet addresses.
	seenIOC := map[string]bool{}
	for i := range s.Conns {
		c := s.Conns[i]
		v, bad := intel.IP(c.Remote)
		if !bad {
			continue
		}
		key := c.Exe + "|" + c.Remote
		if seenIOC[key] {
			continue
		}
		seenIOC[key] = true
		name := filepath.Base(c.Exe)
		if c.Exe == "" {
			name = "A program"
		}
		f := newBehavior(baseline.NetworkIOC, key)
		f.Category, f.PID, f.Path = string(ThreatIntelHit), c.PID, c.Exe
		f.Change.Conn = &c
		sev := v.Severity
		if sev < Medium {
			sev = Medium
		}
		if c.Inbound {
			f.Title = "Known attacker connected to port " + uitoa(c.LocalPort)
			f.Severity = sev
			if f.Severity > High {
				f.Severity = High
			}
			f.Why = []string{c.Remote + " is listed by " + v.Source + " (" + v.Detail + ") and is connected to a service on this device."}
			f.Actions = []Action{Block, Trust, Review}
		} else {
			f.Title = name + " is connected to a known malicious server"
			f.Severity = sev
			f.Why = []string{c.Remote + " is listed by " + v.Source + " as " + v.Detail + ".", "Malware connects to servers like this to receive commands and send out stolen data."}
			f.Actions = []Action{Trust, Kill, Block, Quarantine}
		}
		add(f)
	}

	children := map[int32][]sensor.Process{}
	for _, p := range s.Processes {
		children[p.PPID] = append(children[p.PPID], p)
	}
	for _, p := range s.Processes {
		cmd := p.Cmdline
		// Reverse shells and miners.
		if revShell.MatchString(cmd) {
			f := newBehavior(baseline.ReverseShell, p.Exe+"|"+cmd)
			f.Title, f.Severity, f.PID, f.Path = "Reverse shell running: "+p.Name, Critical, p.PID, p.Exe
			f.Why = []string{"Its command line hands a shell on this computer to a remote machine. This is how attackers, and AI agents told to, take control."}
			f.Category = string(RogueAgent)
			f.Actions = []Action{Trust, Kill}
			add(f)
		}
		if minerCmd.MatchString(cmd) || minerCmd.MatchString(p.Name) {
			f := newBehavior(baseline.Miner, p.Exe)
			f.Title, f.Severity, f.PID, f.Path = "Crypto miner running: "+p.Name, High, p.PID, p.Exe
			f.Why = []string{"It looks like a cryptocurrency miner. Hidden miners use your power and hardware for someone else's profit."}
			f.Category = string(CryptoMining)
			f.SHA256 = p.SHA256
			f.Actions = []Action{Trust, Kill, Quarantine}
			add(f)
		}
		// Credential and wallet files open in an unexpected program.
		if len(p.Sensitive) > 0 && !sensor.ExpectedOwner(p.Exe) {
			f := newBehavior(baseline.CredentialRead, p.Exe)
			f.Title, f.Severity, f.PID, f.Path = filepath.Base(p.Exe)+" is reading your passwords or wallets", High, p.PID, p.Exe
			f.Why = []string{"It has these open: " + strings.Join(shortPaths(p.Sensitive, 4), ", ") + ".", "Only your browser or wallet app should touch these. Infostealers and rogue agents read them to take over accounts and empty wallets."}
			f.Category = string(Infostealer)
			f.SHA256 = p.SHA256
			f.Actions = []Action{Trust, Kill, Quarantine}
			add(f)
		}
		// Shells spawned by AI agents, and bursts of shells.
		kids := children[p.PID]
		shells := 0
		for _, k := range kids {
			if shellName.MatchString(k.Name) {
				shells++
			}
		}
		if shells == 0 {
			continue
		}
		if sig, ok := Match(p); ok && (sig.Category == LLMRuntime || sig.Category == AgentFramework || sig.Category == BrowserControl) {
			f := newBehavior(baseline.AIShell, p.Exe+"|"+sig.Name)
			f.Title, f.Severity, f.PID, f.Path = sig.Name+" is running shell commands", High, p.PID, p.Exe
			f.Why = []string{"An AI agent or model runtime started " + itoa(shells) + " shell(s). An agent with a shell can do anything you can: read files, install software, send data out."}
			f.Category = string(RogueAgent)
			f.Actions = []Action{Trust, Kill}
			add(f)
		} else if shells >= ShellBurst && !shellName.MatchString(p.Name) && !isTerminal(p.Name) {
			f := newBehavior(baseline.ShellBurst, p.Exe)
			f.Title, f.Severity, f.PID, f.Path = filepath.Base(p.Exe)+" opened "+itoa(shells)+" shells at once", Medium, p.PID, p.Exe
			f.Why = []string{"Many shells from one program at the same moment is machine-speed behaviour, typical of automated agents and scripts working through a target."}
			f.Category = string(RogueAgent)
			f.Actions = []Action{Trust, Kill}
			add(f)
		}
	}
	hackBehavior(s, byPID, add)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

var terminals = regexp.MustCompile(`(?i)^(gnome-terminal.*|konsole|xterm|alacritty|kitty|wezterm.*|iterm2|terminal|windowsterminal|conhost|openconsole|tmux.*|screen|sshd|code|cursor|systemd|init|login|su|sudo|make|ninja|bazel.*|go|cargo|node|npm|java)(\.exe)?$`)

func isTerminal(name string) bool { return terminals.MatchString(name) }

func newBehavior(kind baseline.Kind, key string) Finding {
	sum := sha256.Sum256([]byte(string(kind) + "\x00" + key))
	return Finding{ID: hex.EncodeToString(sum[:])[:12], Change: baseline.Change{Kind: kind, Key: key}}
}

func shortPaths(ps []string, n int) []string {
	out := []string{}
	for i, p := range ps {
		if i == n {
			out = append(out, "…")
			break
		}
		parts := strings.Split(filepath.ToSlash(p), "/")
		if len(parts) > 3 {
			p = "…/" + strings.Join(parts[len(parts)-3:], "/")
		}
		out = append(out, p)
	}
	return out
}
