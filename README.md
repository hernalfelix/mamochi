<p align="center"><img src="docs/mamochi.svg" width="160" alt="Mamochi"></p>

<h1 align="center">Mamochi</h1>
<p align="center"><b>A small guardian for your computer that learns from every other one.</b></p>

Attacks are getting faster because more of them are run by AI agents and
uncensored models. A single machine on its own cannot keep up with that.
Mamochi is a lightweight endpoint guardian: it learns what is normal on your
device, flags what changes, explains it in plain words, and shares what it
learns with every other Mamochi.

It watches for classic threats and for the new kind: AI agents and model
runtimes that start on their own, browsers being remote-controlled, and
programs quietly talking to AI APIs.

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
| Downloads | new executables, double extensions like `invoice.pdf.exe`, files the collective flagged |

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

Run your own hub with `mamochi-hub`.

## Your Mochi on Telegram

Create a bot with [@BotFather](https://t.me/BotFather), then:

```sh
mamochi telegram setup <your-bot-token>
mamochi telegram pair      # shows a one-time code
mamochi watch
```

Send `/pair CODE` to your bot. From then on alerts arrive in that chat with
buttons to trust, stop, quarantine or disable. Only the paired chat is
answered. `/status`, `/scan` and `/findings` work any time.

## Install and run

Requires Go 1.26 or newer.

```sh
go install github.com/hernalfelix/mamochi/cmd/mamochi@latest

mamochi scan          # look once
mamochi watch         # keep watching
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
noise on busy machines; `trust` teaches Mamochi what is normal for you. It
does not replace a full antivirus yet and has not been audited.

## Development

```sh
go test ./...
GOOS=windows go build ./cmd/...
```

## License

Apache-2.0
