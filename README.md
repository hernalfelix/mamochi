<p align="center"><img src="docs/mamochi-logo.png" width="360" alt="Mamochi, decentralized cyber immunity"></p>

<h1 align="center">Mamochi</h1>
<p align="center"><b>Fight bad AI with good AI.</b></p>
<p align="center">Mamochi watches your computer for rogue AI, malware and drainers, alerts you on Telegram, and shares every catch with all Mamochis.</p>
<p align="center"><a href="https://mamochi.tech">mamochi.tech</a> · <a href="https://mamochi.tech/docs">Docs</a> · <a href="https://x.com/MamochiTech">@MamochiTech</a></p>

Attacks are getting faster because more of them are run by AI agents and
uncensored models. No single machine, and no single vendor, can keep up
with that alone. Mamochi runs on your own computer, learns what is normal
there, flags what changes, explains it in plain words, and shares what it
catches with every other Mamochi. Every device that joins makes all the
others stronger.

It covers classic threats (malware, stealers, miners, ransomware, phishing)
and the new kind: AI agents that open shells, rogue MCP tools, uncensored
local models, remote-controlled browsers, fake wallet extensions and
drainers.

![Dashboard](docs/dashboard.png)

## What it watches

| Area | Examples of what gets flagged |
| --- | --- |
| Programs | new programs, programs running from temp or download folders, files deleted while running, programs whose file changed on disk |
| AI and agents | local LLM runtimes (Ollama, llama.cpp, LM Studio, vLLM, ...), agent frameworks (Open Interpreter, CrewAI, AutoGen, browser-use, ...), agents started by a script instead of by you |
| Remote control | browser remote-debugging (`--remote-debugging-port`, port 9222), headless automation, remote-access tools (AnyDesk, TeamViewer, RustDesk, ...), tunnels (ngrok, cloudflared, frp, chisel) |
| AI connections | programs Mamochi has not seen talking to OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter and other AI APIs |
| Open ports | new listeners, model servers open to the network (for example Ollama on `0.0.0.0:11434`) |
| Startup | new autostart entries, services, cron jobs, Run keys, LaunchAgents, especially ones that `curl \| bash` or use encoded PowerShell |
| Protected files | hosts file, SSH `authorized_keys`, sudoers, `ld.so.preload`, shell startup files |
| Downloads | new executables, double extensions like `invoice.pdf.exe`, files the collective flagged, downloads that came from known phishing sites |
| AI tools | MCP servers added to Claude, Cursor, Windsurf, VS Code or Zed, especially ones that run shell commands, fetch scripts or point at raw IPs; uncensored and large local models |
| Browser extensions | fake MetaMask, Phantom, Coinbase, Trust or Rabby wallets, sideloaded extensions, extensions with debugger, clipboard, proxy or all-sites access |
| Behaviour | AI agents spawning shells, bursts of shell commands, programs reading browser passwords, SSH keys or wallet vaults, reverse shells, crypto miners |
| AI hacking frameworks | ARTEX and its forks, PentAGI, HexStrike AI, Strix, CAI, PentestGPT and Villager running or on disk, and any AI agent that launches attack tools such as nmap, sqlmap, nuclei, hydra or Metasploit |
| Rootkits (Linux) | processes hidden from the process list, kernel modules hidden from the module list, known rootkit modules (Diamorphine, Reptile, Suterusu, ...), `ld.so.preload` library hijacks and rootkit files |
| Network | connections to botnet command servers, hijacked networks and known attackers from trusted intel feeds |
| Bait files | fake wallet, seed phrase and key files that only a stealer or a misled AI agent would open (`mamochi bait on`) |
| File integrity | every file in folders you protect (`mamochi protect FOLDER`): changes, new files and deletions |

### Antivirus

`mamochi scan-files` checks your downloads, desktop, temp and startup
folders (or any path you give it) against the collective, the trusted
intel feeds and built-in signatures: EICAR, XMRig miners, browser and
wallet stealers, Discord and Telegram token grabbers, crypto clippers,
drainer kits, reverse shells, PowerShell download cradles, PHP web shells,
malicious shortcuts, ransom notes, scripts that let an LLM run commands in
a loop, and prompt injection aimed at AI assistants. Zip archives are
opened and the files inside are checked too.

Real-time protection: while `mamochi watch` runs, every file that lands in
Downloads or on the Desktop is scanned within about two seconds of the
download finishing, and the alert reaches your Telegram right away. One
tap on Quarantine and the file is locked away (reversible with
`mamochi restore`). New programs are scanned on every regular scan.

### Bait

`mamochi bait on` plants a few fake wallet and key files in your home
folder. They hold nothing real: the seed phrase is not a valid phrase and
the private key is one digit short, so no wallet accepts them. When a
program opens one you get an alert right away, and Mamochi points out when
the program was started by an AI agent.

- Linux: names the exact program, without root, and offers to stop it. A few
  programs that open files without waiting (GNU `grep`, for example) and
  programs of other users are reported without a name.
- macOS and Windows: Mamochi can only see that a bait was read, not by whom,
  and only if the system records read times. Many Windows computers do not;
  there `mamochi bait on` says so and stays off.
- Search indexers and known backup tools are ignored. Anything else you
  trust once stays quiet.

Bait is off until you turn it on. `mamochi bait off` removes the files.

### Trusted intel

The hub pulls free public feeds and refreshes them around the clock:
abuse.ch Feodo Tracker, Spamhaus DROP, Emerging Threats, CINS Army, IPsum,
blocklist.de, ScamSniffer (scam sites and drainer addresses),
Phishing.Database and the CISA Known Exploited Vulnerabilities catalog.
MalwareBazaar and ThreatFox are added when the hub has an abuse.ch
Auth-Key (`ABUSECH_AUTH_KEY`). Address and hash lists are downloaded to
every device and checked locally. Domains stay on the hub and are checked
by the first hex characters of their hash, so the hub never learns which
site a device looked up. `mamochi check LINK|IP|WALLET|FILE` asks on demand.

Nothing is reported during the first three scans while Mamochi learns the
device. After that it only speaks up about changes.

## The collective

Every Mamochi can join a hub. Devices sign short reports with their own
key. Reports contain file hashes only, never files, paths or personal data.

- A hash is published as malicious only after **3 different devices**
  confirmed it (by quarantining or stopping it). One device reporting a
  hundred times still counts once.
- A new hash that shows up on **5 or more devices within 24 hours** is
  listed as a possible swarm, which is what an automated campaign looks like
  from the outside.
- The feed carries a root hash over the malicious list, so it can be
  anchored on Ethereum and anyone can check they got the real list.

Any hub works: `mamochi collective --hub https://hub.example`.

## Your Mochi on Telegram

There is one Mamochi bot for everyone. Link your computer to it:

```sh
mamochi link     # shows a one-time code
mamochi watch
```

Send `/link CODE` to the bot (or tap the link `mamochi link` prints). From
then on alerts arrive in that chat with buttons to trust, stop, quarantine
or disable, and the action runs on your computer within seconds. The agent
only makes outgoing connections, so nothing needs to be opened on your
network. `/devices`, `/status`, `/findings` and `/stats` work any time,
`/check` tells you if a link, wallet address, IP or hash is known to be
malicious, and one chat can watch several computers.

Only a linked chat sees a device's details (host name, titles, paths). The
hub's public statistics only count the kind of threat, its severity and the
country, which comes from Cloudflare's country header. IP addresses are
never stored. `mamochi offline` disconnects from the hub entirely.

## Threat map

The hub serves a live public page: protected devices by country,
detections as they happen, what Mamochis catch, and the shared threat
feed with its root hash, the trusted intel sources, actively exploited
vulnerabilities and a "check anything" box. Run your own with:

```sh
MAMOCHI_BOT_TOKEN=... mamochi-hub -addr 127.0.0.1:7314 -data /var/lib/mamochi/hub.json \
  -intel-dir /var/lib/mamochi/intel -cloudflare
```

## Install and run

Requires Go 1.26 or newer.

```sh
go install github.com/hernalfelix/mamochi/cmd/mamochi@latest

mamochi               # start watching (or double-click the download)
mamochi scan          # look once
mamochi scan-files    # full antivirus scan
mamochi protect DIR   # file integrity for a folder
mamochi bait on       # fake wallet files that catch stealers
mamochi check THING   # is this link, wallet, IP or file known bad?
mamochi install       # start at every login (no admin needed)
mamochi dashboard     # local page on 127.0.0.1
```

Builds for Windows, macOS and Linux. Some checks (all processes, system
services) see more when run with admin rights; Mamochi works without them.

## You stay in control

- Mamochi never acts on its own in this version. Every fix is a choice you
  make: trust it, stop it, quarantine it or disable it.
- Quarantine and disable move files into a vault instead of deleting them.
  `mamochi vault` lists them and `mamochi restore ID` puts them back.
- Before stopping a process Mamochi checks it is still the same program.
- The dashboard only listens on this computer and needs a session token.
- Everything lives in one folder (`mamochi status` shows it). Delete the
  folder and Mamochi is gone.

## Status

Early and moving fast. Detection rules are heuristics and will produce some
noise on busy machines; `trust` teaches Mamochi what is normal for you. The
antivirus uses signatures and intel feeds, not a commercial engine, and the
code has not been audited yet. Run it next to your existing antivirus.

## Development

```sh
go test ./...
GOOS=windows go build ./cmd/...
```

## License

Apache-2.0
