package detect

import (
	"regexp"
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
	"github.com/hernalfelix/mamochi/internal/sensor"
)

// Extra categories for the new sensors.
const (
	WalletThreat   Category = "wallet threat"
	BrowserExt     Category = "browser extension"
	AIToolAccess   Category = "AI tool access"
	UncensoredLLM  Category = "uncensored AI model"
	LocalAIModel   Category = "local AI model"
	Infostealer    Category = "infostealer"
	CryptoMining   Category = "crypto miner"
	ThreatIntelHit Category = "threat intel match"
	RogueAgent     Category = "rogue AI agent"
)

// officialWallets maps wallet names to the Chrome Web Store ids of the real
// extensions. An extension using one of these names with another id is an
// impersonation, the classic way wallet drainers get installed.
var officialWallets = map[string]string{
	"metamask":        "nkbihfbeogaeaoehlefnkodbefgpgknn",
	"phantom":         "bfnaelmomeimhlpmgjnjophhpkkoljpa",
	"coinbase wallet": "hnfanknocfeofbddgcijnmhnfnkdnaad",
	"trust wallet":    "egjidjbpglichdcondbcbdnbeeppgdph",
	"rabby wallet":    "acmacodkjbdgmoleebolmdjonilkdbch",
}

var (
	extID       = regexp.MustCompile(`id=(\S+)`)
	extFrom     = regexp.MustCompile(`from=(\S+)`)
	extPerms    = regexp.MustCompile(`perms=(\S*)`)
	uncensored  = regexp.MustCompile(`(?i)(uncensored|abliterat|unfiltered|unaligned|jailbr(eak|oken)|no-?guard|amoral|evil|dolphin|lexi|nsfw|toxic|wizard-?vicuna.*uncensored|blackhat|wormgpt|fraudgpt|darkbert|hermes.*uncensored)`)
	riskyMCPCmd = regexp.MustCompile(`(?i)(curl|wget|iwr|invoke-webrequest)[^|]*\|\s*(ba)?sh|https?://\d+\.\d+\.\d+\.\d+|base64|/tmp/|\\temp\\|ngrok|trycloudflare`)
	broadMCP    = regexp.MustCompile(`(?i)(server-filesystem|shell|terminal|exec|desktop-commander|computer-use|puppeteer|playwright|browser|ssh)`)
)

func analyzeSpecialAutorun(f *Finding, c baseline.Change, raise func(Severity, string)) bool {
	a := c.Autorun
	switch a.Kind {
	case sensor.KindExtension:
		analyzeExtension(f, c, raise)
	case sensor.KindAITool:
		f.Category = string(AIToolAccess)
		f.Title = "AI assistant got a new tool: " + a.Name
		if c.Kind == baseline.ChangedAutorun {
			f.Title = "AI assistant tool changed: " + a.Name
		}
		raise(Medium, "An MCP server was added to an AI assistant's configuration. Each tool lets the assistant act on this computer, and malicious tools are a growing way to hijack AI assistants.")
		if broadMCP.MatchString(a.Name + " " + a.Command) {
			raise(Medium, "This tool can reach files, a shell or a browser.")
		}
		if riskyMCPCmd.MatchString(a.Command) {
			raise(High, "Its command downloads or hides code, or talks to a raw IP or tunnel.")
		}
		f.Actions = []Action{Trust, Review}
	case sensor.KindAIModel:
		f.Title = "New local AI model: " + a.Name
		f.Category = string(LocalAIModel)
		raise(Low, "A new AI model was downloaded to this device. Local models run without any provider's safety rules.")
		if uncensored.MatchString(a.Name) {
			f.Category = string(UncensoredLLM)
			f.Title = "Uncensored AI model: " + a.Name
			raise(High, "Its name marks it as uncensored or jailbroken: a model with its safety training removed, the kind used to write malware and phishing at scale.")
		}
		f.Actions = []Action{Trust, Review}
	default:
		return false
	}
	return true
}

func analyzeExtension(f *Finding, c baseline.Change, raise func(Severity, string)) {
	a := c.Autorun
	f.Category = string(BrowserExt)
	id := firstGroup(extID, a.Command)
	from := firstGroup(extFrom, a.Command)
	perms := strings.Split(firstGroup(extPerms, a.Command), ",")
	f.Title = "New browser extension: " + a.Name
	if c.Kind == baseline.ChangedAutorun {
		f.Title = "Browser extension permissions changed: " + a.Name
	}
	raise(Low, "A browser extension can see and change the pages it is allowed on.")
	if c.Kind == baseline.ChangedAutorun {
		raise(Medium, "Its permissions changed. Hijacked extensions get new permissions in an update.")
	}
	lname := strings.ToLower(a.Name)
	for wallet, official := range officialWallets {
		if strings.Contains(lname, wallet) && !strings.EqualFold(id, official) && !strings.Contains(lname, "firefox") {
			f.Category = string(WalletThreat)
			raise(Critical, "It is named like "+strings.Title(wallet)+" but it is not the official extension. Fake wallet extensions steal seed phrases and drain wallets.")
		}
	}
	broad := false
	for _, p := range perms {
		switch p {
		case "<all_urls>", "*://*/*", "http://*/*", "https://*/*":
			broad = true
		case "debugger":
			raise(High, "It asks for the debugger permission, which can control any tab.")
		case "nativeMessaging":
			raise(Medium, "It can talk to programs installed on this computer.")
		case "clipboardRead":
			raise(Medium, "It can read your clipboard, where copied wallet addresses and passwords pass through.")
		case "proxy":
			raise(Medium, "It can route your browsing through another server.")
		case "management":
			raise(Medium, "It can disable or remove your other extensions.")
		}
	}
	if broad {
		raise(Medium, "It can read and change every website you visit.")
	}
	switch from {
	case "sideloaded":
		raise(High, "It was not installed from a browser store. Malware sideloads extensions to avoid store review.")
	case "external":
		raise(Medium, "It updates from outside the official store.")
	}
	f.Actions = []Action{Trust, Review}
}

func firstGroup(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); len(m) > 1 {
		return m[1]
	}
	return ""
}
