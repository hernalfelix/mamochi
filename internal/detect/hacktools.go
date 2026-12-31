package detect

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

// AIHackTool is an autonomous, AI-driven attack framework.
const AIHackTool Category = "AI hacking framework"

// HackFramework recognises one AI-driven offensive framework.
type HackFramework struct {
	Name  string
	About string
	// Prog matches the program name; Cmd matches the command line.
	Prog *regexp.Regexp
	Cmd  *regexp.Regexp
}

// HackFrameworks are open source AI attack frameworks seen in real attacks
// or widely forked. They are legitimate for authorised testing, so a finding
// can be trusted by a pentester who runs them on purpose.
var HackFrameworks = []HackFramework{
	{Name: "ARTEX", About: "ARTEX is an autonomous multi-agent AI penetration framework. Criminal groups have used its forks in 2026 to break into company networks within hours.",
		Prog: regexp.MustCompile(`(?i)^artex(-[a-z0-9-]+)?(\.exe)?$`),
		Cmd:  regexp.MustCompile(`(?i)(autumn-27/artex|[/\\]artex(-(server|runner|worker|exec-wrap|mcp-server|mcp-bridge|egress-proxy|adb[a-z-]*))?(\.exe)?(\s|$)|\bARTEX_(LLM|RUNNER)_)`)},
	{Name: "PentAGI", About: "PentAGI is a fully autonomous AI pentesting system that plans and runs attacks on its own.",
		Prog: regexp.MustCompile(`(?i)^pentagi(\.exe)?$`),
		Cmd:  regexp.MustCompile(`(?i)vxcontrol/pentagi`)},
	{Name: "HexStrike AI", About: "HexStrike AI connects AI agents to more than a hundred attack tools through MCP. Attackers adopted it within days of its release.",
		Cmd: regexp.MustCompile(`(?i)hexstrike_(server|mcp)\.py|hexstrike-ai`)},
	{Name: "Strix", About: "Strix runs autonomous AI agents that find and exploit vulnerabilities.",
		Cmd: regexp.MustCompile(`(?i)(usestrix|strix-agent|[/\\]strix\s+(--target|-t)\s)`)},
	{Name: "CAI", About: "CAI (Cybersecurity AI) is an agent framework for automated offensive security.",
		Cmd: regexp.MustCompile(`(?i)(aliasrobotics/cai|cai-framework|\bcai\.cli\b)`)},
	{Name: "PentestGPT", About: "PentestGPT lets a language model drive a penetration test step by step.",
		Prog: regexp.MustCompile(`(?i)^pentestgpt(\.exe)?$`),
		Cmd:  regexp.MustCompile(`(?i)pentestgpt`)},
	{Name: "Villager", About: "Villager is an AI-native attack framework that automates intrusion with language models and Kali tools.",
		Cmd: regexp.MustCompile(`(?i)(cyberspike|-m\s+villager\b|[/\\]villager(\.exe)?\s)`)},
}

// MatchHackFramework reports which framework a process belongs to.
func MatchHackFramework(p sensor.Process) (HackFramework, bool) {
	name := p.Name
	if name == "" {
		name = filepath.Base(p.Exe)
	}
	for _, h := range HackFrameworks {
		if h.Prog != nil && h.Prog.MatchString(name) {
			return h, true
		}
		if h.Cmd != nil && (h.Cmd.MatchString(p.Cmdline) || h.Cmd.MatchString(p.Exe)) {
			return h, true
		}
	}
	return HackFramework{}, false
}

// attackTool matches programs used to scan, brute force or exploit others.
var attackTool = regexp.MustCompile(`(?i)^(nmap|masscan|zmap|rustscan|naabu|nuclei|sqlmap|hydra|medusa|ncrack|msfconsole|msfvenom|msfrpcd|ffuf|gobuster|feroxbuster|dirsearch|nikto|wpscan|netexec|nxc|crackmapexec|responder|bloodhound-python|certipy|kerbrute|evil-winrm|hashcat|john|subfinder|amass|impacket-[a-z]+|secretsdump\.py|psexec\.py|wmiexec\.py|smbexec\.py|getuserspns\.py)(\.exe)?$`)

// IsAttackTool reports whether a program name is an offensive tool.
func IsAttackTool(name string) bool { return attackTool.MatchString(name) }

// hackBehavior finds AI attack frameworks and AI agents driving attack tools.
func hackBehavior(s sensor.Snapshot, byPID map[int32]sensor.Process, add func(Finding)) {
	reported := map[int32]bool{}
	for _, p := range s.Processes {
		if h, ok := MatchHackFramework(p); ok {
			// Report the top of a framework's process tree only once.
			if parent, ok := byPID[p.PPID]; ok {
				if ph, ok := MatchHackFramework(parent); ok && ph.Name == h.Name {
					continue
				}
			}
			f := newBehavior(baseline.HackTool, h.Name+"|"+p.Exe)
			f.Title, f.Severity, f.PID, f.Path, f.SHA256 = "AI hacking framework running: "+h.Name, High, p.PID, p.Exe, p.SHA256
			f.Why = []string{h.About, "If you did not start it for an authorised test, someone may be using this computer to attack others or to explore your network."}
			f.Category = string(AIHackTool)
			f.Actions = []Action{Trust, Kill, Quarantine}
			add(f)
			reported[p.PID] = true
		}
	}
	// Attack tools started by an AI agent or framework, up to four levels up.
	for _, p := range s.Processes {
		name := p.Name
		if name == "" {
			name = filepath.Base(p.Exe)
		}
		if !attackTool.MatchString(name) {
			continue
		}
		cur := p
		for depth := 0; depth < 4; depth++ {
			parent, ok := byPID[cur.PPID]
			if !ok || parent.PID == cur.PID {
				break
			}
			driver := ""
			if h, ok := MatchHackFramework(parent); ok {
				driver = h.Name
			} else if sig, ok := Match(parent); ok && (sig.Category == LLMRuntime || sig.Category == AgentFramework) {
				driver = sig.Name
			}
			if driver != "" {
				f := newBehavior(baseline.AIAttack, driver+"|"+strings.ToLower(name))
				f.Title, f.Severity, f.PID, f.Path = driver+" is running the attack tool "+name, High, p.PID, p.Exe
				f.Why = []string{"An AI agent started " + name + ", a tool for scanning, brute forcing or exploiting other machines.", "AI-driven attacks move at machine speed. Stop it unless you are running an authorised test."}
				f.Category = string(AIHackTool)
				f.Actions = []Action{Trust, Kill}
				add(f)
				break
			}
			cur = parent
		}
	}
}
