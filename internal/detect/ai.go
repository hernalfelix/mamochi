package detect

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hernalfelix/mamochi/internal/sensor"
)

// Category groups what kind of AI or agent tooling a program looks like.
type Category string

const (
	LLMRuntime     Category = "local LLM runtime"
	AgentFramework Category = "AI agent framework"
	BrowserControl Category = "browser automation"
	RemoteAccess   Category = "remote access tool"
	Tunnel         Category = "network tunnel"
)

// Signature recognises a family of AI, agent or remote-control tools from a
// program's name, path or command line. Signatures do not say a tool is
// malicious. They tell Mamochi that something able to act on its own, or to
// be driven from elsewhere, appeared on the device.
type Signature struct {
	Name     string
	Category Category
	match    *regexp.Regexp
}

// Signatures is the built-in catalog. Patterns match the lower-cased
// executable name and command line.
var Signatures = []Signature{
	{"Ollama", LLMRuntime, regexp.MustCompile(`(^|[/\\ ])ollama(\.exe)?( |$)`)},
	{"llama.cpp", LLMRuntime, regexp.MustCompile(`(^|[/\\ ])(llama-server|llama-cli|llama\.cpp|llamafile)`)},
	{"LM Studio", LLMRuntime, regexp.MustCompile(`lm ?studio|lms(\.exe)? (server|load)`)},
	{"KoboldCpp", LLMRuntime, regexp.MustCompile(`koboldcpp`)},
	{"text-generation-webui", LLMRuntime, regexp.MustCompile(`text-generation-webui|oobabooga|server\.py .*--model`)},
	{"vLLM", LLMRuntime, regexp.MustCompile(`vllm(\.entrypoints)?|vllm serve`)},
	{"LocalAI", LLMRuntime, regexp.MustCompile(`(^|[/\\ ])local-?ai( |$|\.exe)`)},
	{"GPT4All", LLMRuntime, regexp.MustCompile(`gpt4all`)},
	{"Jan", LLMRuntime, regexp.MustCompile(`(^|[/\\])jan(\.exe)?( |$)|cortex(\.exe)? (serve|start)`)},
	{"Open Interpreter", AgentFramework, regexp.MustCompile(`open-?interpreter|(^|[/\\ ])interpreter( |$)`)},
	{"AutoGPT", AgentFramework, regexp.MustCompile(`autogpt|auto-gpt`)},
	{"CrewAI", AgentFramework, regexp.MustCompile(`crewai`)},
	{"AutoGen", AgentFramework, regexp.MustCompile(`autogen`)},
	{"LangChain agent", AgentFramework, regexp.MustCompile(`langchain|langgraph`)},
	{"browser-use", AgentFramework, regexp.MustCompile(`browser[-_]use`)},
	{"desktop automation", AgentFramework, regexp.MustCompile(`pyautogui|pynput|computer[-_]use`)},
	{"headless browser", BrowserControl, regexp.MustCompile(`--headless|puppeteer|playwright|selenium|chromedriver|geckodriver|msedgedriver`)},
	{"browser remote debugging", BrowserControl, regexp.MustCompile(`--remote-debugging-(port|pipe)|--remote-allow-origins`)},
	{"AnyDesk", RemoteAccess, regexp.MustCompile(`anydesk`)},
	{"TeamViewer", RemoteAccess, regexp.MustCompile(`teamviewer`)},
	{"RustDesk", RemoteAccess, regexp.MustCompile(`rustdesk`)},
	{"ScreenConnect", RemoteAccess, regexp.MustCompile(`screenconnect|connectwise`)},
	{"VNC server", RemoteAccess, regexp.MustCompile(`(x11|tight|ultra|real|tiger)?vnc(server)?`)},
	{"ngrok", Tunnel, regexp.MustCompile(`(^|[/\\ ])ngrok`)},
	{"Cloudflare tunnel", Tunnel, regexp.MustCompile(`cloudflared.* tunnel`)},
	{"frp", Tunnel, regexp.MustCompile(`(^|[/\\ ])frpc(\.exe)?( |$)`)},
	{"chisel", Tunnel, regexp.MustCompile(`(^|[/\\ ])chisel(\.exe)? (client|server)`)},
}

// Match returns the first catalog entry that fits the process, if any.
func Match(p sensor.Process) (Signature, bool) {
	hay := strings.ToLower(filepath.Base(p.Exe) + " " + p.Name + " " + p.Cmdline)
	for _, s := range Signatures {
		if s.match.MatchString(hay) {
			return s, true
		}
	}
	return Signature{}, false
}

// shells are interpreters that hide what an agent framework really runs.
var shells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "cmd.exe": true, "powershell.exe": true,
	"pwsh": true, "pwsh.exe": true, "wscript.exe": true, "cscript.exe": true, "python": true,
	"python3": true, "python.exe": true, "node": true, "node.exe": true,
}

// knownLLMPorts are default ports of local model servers.
var knownLLMPorts = map[uint32]string{11434: "Ollama", 1234: "LM Studio", 8080: "llama.cpp / LocalAI", 5001: "KoboldCpp", 7860: "text-generation-webui", 8000: "vLLM"}

// aiProcess explains why an AI or agent program matters.
func aiProcess(sig Signature, p sensor.Process) (Severity, []string) {
	var why []string
	sev := Medium
	switch sig.Category {
	case LLMRuntime:
		why = append(why, sig.Name+" is a local AI model runtime. It is fine if you started it; if not, something on this device is running its own model.")
	case AgentFramework:
		why = append(why, sig.Name+" lets an AI act on this computer: run commands, open files and browse on its own.")
	case BrowserControl:
		sev = High
		why = append(why, "A browser is being controlled by a program ("+sig.Name+"). That is how AI agents and session stealers use your logged-in accounts.")
	case RemoteAccess:
		sev = High
		why = append(why, sig.Name+" lets someone control this computer from elsewhere. Scammers and attack tools install these to take over.")
	case Tunnel:
		sev = High
		why = append(why, sig.Name+" opens a tunnel that makes this device reachable from the internet, a common way to drive it remotely.")
	}
	if shells[strings.ToLower(p.Parent)] {
		why = append(why, "It was started by a script or shell ("+p.Parent+"), not by you opening an app.")
		if sev < High {
			sev = High
		}
	}
	return sev, why
}
