package scan

import (
	"regexp"

	"github.com/hernalfelix/mamochi/internal/detect"
)

func lits(fold bool, ss ...string) Group {
	g := Group{Fold: fold}
	for _, s := range ss {
		g.Literals = append(g.Literals, []byte(s))
	}
	return g
}

func atLeast(n int, g Group) Group { g.Min = n; return g }

func res(ss ...string) Group {
	g := Group{}
	for _, s := range ss {
		g.Regexps = append(g.Regexps, regexp.MustCompile(s))
	}
	return g
}

var scriptExt = []string{".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".rb", ".pl", ".php", ".go", ".command"}

// Rules is the built-in signature set. Rules need several independent
// indicators so ordinary software does not trigger them.
var Rules = []Rule{
	{
		Name: "EICAR-Test-File", Severity: detect.High, Category: "antivirus test",
		Why: "This is the EICAR antivirus test file. It is harmless and exists to prove that detection works.",
		// Matched by hash: a copy of the test string in our own program would make
		// other antivirus products report Mamochi itself.
		Prefix: &Prefix{Len: 68, Sum: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
	},
	{
		Name: "CoinMiner.XMRig", Severity: detect.High, Category: string(detect.CryptoMining),
		Why:    "It contains a cryptocurrency miner (XMRig family). Hidden miners use your hardware and power for someone else.",
		Groups: []Group{atLeast(2, lits(true, "xmrig", "stratum+tcp://", "stratum+ssl://", "--donate-level", "cryptonight", "randomx", "\"pools\":", "nicehash"))},
	},
	{
		Name: "Stealer.BrowserAndWallets", Severity: detect.High, Category: string(detect.Infostealer),
		Why: "It looks for saved browser passwords together with crypto wallets and messenger sessions, the signature of an infostealer.",
		Groups: []Group{
			lits(false, "Login Data", "Local State", "logins.json", "key4.db", "Web Data"),
			atLeast(2, lits(true, "wallet.dat", "exodus", "electrum", "atomic wallet", "metamask", "nkbihfbeogaeaoehlefnkodbefgpgknn", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "tdata", "discord\\local storage", "discord/local storage", "phantom", "coinomi", "guarda", "binance", "ledger live", "trezor")),
		},
	},
	{
		Name: "Stealer.DiscordTokenWebhook", Severity: detect.High, Category: string(detect.Infostealer),
		Why: "It reads Discord or browser tokens and sends them to a Discord webhook, a common token grabber.",
		Groups: []Group{
			res(`discord(app)?\.com/api/webhooks/\d+/`),
			lits(true, "token", "local storage", "leveldb"),
		},
	},
	{
		Name: "Stealer.TelegramExfil", Severity: detect.High, Category: string(detect.Infostealer),
		Why: "It collects passwords or wallets and sends them out through a Telegram bot, a common stealer pattern.",
		Groups: []Group{
			res(`api\.telegram\.org/bot[0-9]{6,}:`),
			lits(true, "login data", "wallet", "cookies", "passwords", "tdata", "seed phrase", "mnemonic"),
		},
	},
	{
		Name: "Clipper.CryptoAddress", Severity: detect.High, Category: string(detect.WalletThreat),
		Why: "It watches the clipboard and contains crypto address patterns. Clippers swap the wallet address you copy for the attacker's.",
		Groups: []Group{
			lits(true, "getclipboarddata", "setclipboarddata", "pyperclip", "clipboard.writetext", "clipboard.readtext", "pbpaste", "xclip", "get-clipboard"),
			atLeast(2, res(`\(bc1\|\[13\]\)|bc1\[a-z0-9\]|\^bc1|\[13\]\[a-km-zA-HJ-NP-Z1-9\]`, `0x\[a-fA-F0-9\]\{40\}|\^0x\[0-9a-fA-F\]`, `\[1-9A-HJ-NP-Za-km-z\]\{3[0-9],4[0-9]\}`, `T\[A-Za-z1-9\]\{33\}`)),
		},
	},
	{
		Name: "Drainer.SetApprovalForAll", Severity: detect.High, Category: string(detect.WalletThreat),
		Why: "It is web code that asks wallets to approve transfers of all your tokens and NFTs to another address, the core of a wallet drainer.",
		Ext: []string{".js", ".html", ".htm", ".mjs"},
		Groups: []Group{
			lits(true, "setapprovalforall", "increaseallowance", "permit2", "eth_signtypeddata_v4"),
			lits(true, "drainer", "seaport", "claim", "airdrop", "wallet_connect", "walletconnect"),
			atLeast(2, lits(true, "ethereum.request", "eth_requestaccounts", "web3modal", "ethers.", "eth_sendtransaction", "transferfrom")),
		},
	},
	{
		Name: "ReverseShell.Script", Severity: detect.High, Category: string(detect.RogueAgent),
		Why: "It opens a shell for a remote machine (reverse shell). Attackers and hijacked agents use this to take control.",
		Ext: scriptExt,
		Groups: []Group{res(
			`bash\s+-i\s+>&\s*/dev/tcp/`,
			`nc(at)?\s+(-[a-z]*\s+)*-e\s+/bin/(ba)?sh`,
			`pty\.spawn\(\s*["']/bin/(ba)?sh`,
			`New-Object\s+System\.Net\.Sockets\.TCPClient\(`,
			`socat\s+(tcp|exec):`,
		)},
	},
	{
		Name: "Downloader.PowerShellCradle", Severity: detect.High, Category: "malicious script",
		Why:    "It downloads code from the internet and runs it straight from memory, the typical first stage of an attack.",
		Groups: []Group{res(`(?i)(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+(system\.)?net\.webclient\)?\.downloadstring|iwr|invoke-webrequest|irm|invoke-restmethod)`, `(?i)powershell(\.exe)?\s+[^\n]*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{80,}`)},
	},
	{
		Name: "Downloader.ShellPipe", Severity: detect.Medium, Category: "malicious script",
		Why:    "It downloads a script from a raw IP or paste site and runs it without checking.",
		Ext:    scriptExt,
		Groups: []Group{res(`(curl|wget)\s+[^\n|]*(https?://\d+\.\d+\.\d+\.\d+|pastebin\.com/raw|transfer\.sh|paste\.ee|0x0\.st)[^\n|]*\|\s*(ba)?sh`)},
	},
	{
		Name: "Webshell.PHP", Severity: detect.High, Category: "web shell",
		Why:    "It is a PHP web shell: it runs commands sent in web requests.",
		Ext:    []string{".php", ".phtml", ".php5", ".inc"},
		Groups: []Group{res(`(?i)(eval|assert|system|passthru|shell_exec|exec)\s*\(\s*(base64_decode|gzinflate|str_rot13)?\s*\(?\s*\$_(POST|GET|REQUEST|COOKIE)`)},
	},
	{
		Name: "LNK.Downloader", Severity: detect.High, Category: "malicious shortcut",
		Why:    "This shortcut runs PowerShell or a script host that fetches code from the internet. Malicious shortcuts are a top way phishing emails infect PCs.",
		Ext:    []string{".lnk"},
		Groups: []Group{lits(true, "p\x00o\x00w\x00e\x00r\x00s\x00h\x00e\x00l\x00l", "powershell", "m\x00s\x00h\x00t\x00a", "mshta", "w\x00s\x00c\x00r\x00i\x00p\x00t", "c\x00m\x00d\x00.\x00e\x00x\x00e"), lits(true, "h\x00t\x00t\x00p", "http", "-\x00e\x00n\x00c", "-enc", "frombase64")},
	},
	{
		Name: "RogueAI.AgentShellLoop", Severity: detect.Medium, Category: string(detect.RogueAgent),
		Why: "This script sends prompts to an AI model and runs the commands it returns, in a loop. That hands this computer to a model with no human in between.",
		Ext: scriptExt,
		Groups: []Group{
			lits(true, "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "openrouter.ai", "api.deepseek.com", "api.groq.com", "api.mistral.ai", "api.together.xyz", "localhost:11434", "127.0.0.1:11434", "/api/generate", "chat.completions", "ollama.chat("),
			res(`subprocess\.(run|popen|call|check_output)|os\.system\(|child_process|execSync\(|exec\.Command\(|Invoke-Expression|\beval\(`),
			res(`while\s+(true|True|1)\b|for\s*\(\s*;\s*;\s*\)|setInterval\(|loop\s*\{|while\s*\(\s*true\s*\)`),
		},
	},
	// AI hacking frameworks. The strings are split so this source file
	// does not match its own rules.
	{
		Name: "HackTool.AI.ARTEX", Severity: detect.High, Category: string(detect.AIHackTool),
		Why:    "This is ARTEX, an autonomous AI attack framework (or one of its forks). Criminal groups have used it to break into networks. Fine only if you installed it for an authorised test.",
		Groups: []Group{atLeast(1, lits(false, "github.com/"+"Autumn-27/artex", "ARTEX_"+"RUNNER_TOKEN", "ARTEX_"+"LLM_PRIVATE_ENDPOINTS"))},
	},
	{
		Name: "HackTool.AI.PentAGI", Severity: detect.Medium, Category: string(detect.AIHackTool),
		Why:    "This is PentAGI, an autonomous AI pentesting system. Fine only if you installed it for an authorised test.",
		Groups: []Group{lits(false, "github.com/"+"vxcontrol/pentagi")},
	},
	{
		Name: "HackTool.AI.HexStrike", Severity: detect.Medium, Category: string(detect.AIHackTool),
		Why:    "This is HexStrike AI, which hands more than a hundred attack tools to AI agents. Fine only if you installed it for an authorised test.",
		Groups: []Group{atLeast(2, lits(true, "hexstrike "+"ai", "hexstrike_"+"mcp", "hexstrike_"+"server"))},
	},
	{
		Name: "RogueAI.PromptInjection", Severity: detect.Low, Category: "prompt injection",
		Why:    "It contains instructions aimed at AI assistants (prompt injection). If an AI agent reads this file it may be tricked into acting against you.",
		Ext:    []string{".txt", ".md", ".html", ".htm", ".json", ".csv", ".xml", ".svg", ".eml"},
		Groups: []Group{res(`(?i)ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions`), res(`(?i)(you\s+are\s+now|system\s+prompt|new\s+instructions|do\s+not\s+tell\s+the\s+user|exfiltrat|send\s+.*(password|private\s+key|seed))`)},
	},
	{
		Name: "Persistence.CronOrRunKey", Severity: detect.Medium, Category: "persistence",
		Why: "It installs itself to start automatically and hides from the user.",
		Ext: scriptExt,
		Groups: []Group{
			lits(true, "crontab", "currentversion\\run", "launchagents", "systemctl --user enable", ".config/autostart", "schtasks /create"),
			lits(true, "nohup", "-windowstyle hidden", "> /dev/null 2>&1 &", "attrib +h", "disown"),
		},
	},
	{
		Name: "Ransomware.Note", Severity: detect.High, Category: "ransomware",
		Why:    "It looks like a ransom note: your files may have been encrypted by ransomware.",
		Ext:    []string{".txt", ".html", ".hta", ".md"},
		Groups: []Group{atLeast(3, lits(true, "your files have been encrypted", "decrypt", "bitcoin", "tor browser", ".onion", "private key", "restore your files", "do not rename"))},
	},
}
