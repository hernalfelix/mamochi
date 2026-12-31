package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Bot is the one central Mamochi Telegram bot. Users link their devices to
// it with a one-time code; only linked chats see a device's findings or can
// act on them.
type Bot struct {
	Token    string
	API      string
	HTTP     *http.Client
	Store    *Store
	Username string
	// Site is the public threat map, shown in /stats.
	Site string
	// Lookup answers /check.
	Lookup func(string) LookupResult
	// Signals is the AI brain queue, used by Investigate (optional).
	Signals *SignalStore
}

// NewBot checks the token and learns the bot's username.
func NewBot(token string, store *Store) (*Bot, error) {
	b := &Bot{Token: token, API: "https://api.telegram.org", HTTP: &http.Client{Timeout: 70 * time.Second}, Store: store}
	var me struct {
		Username string `json:"username"`
	}
	if err := b.call("getMe", map[string]any{}, &me); err != nil {
		return nil, err
	}
	b.Username = me.Username
	_ = b.call("setMyCommands", map[string]any{"commands": []map[string]string{
		{"command": "link", "description": "Link a device: /link CODE"},
		{"command": "devices", "description": "Your linked devices"},
		{"command": "status", "description": "How your Mochis are doing"},
		{"command": "findings", "description": "Open findings with actions"},
		{"command": "stats", "description": "Collective statistics"},
		{"command": "check", "description": "Check a link, wallet address, IP or file hash"},
		{"command": "points", "description": "Your Mochi points and invite link"},
		{"command": "unlink", "description": "Unlink a device"},
		{"command": "help", "description": "How Mamochi works"},
	}}, nil)
	return b, nil
}

// Button is an inline keyboard button.
type Button struct {
	Text string `json:"text"`
	Data string `json:"callback_data,omitempty"`
	URL  string `json:"url,omitempty"`
}

func (b *Bot) call(method string, body any, out any) error {
	data, _ := json.Marshal(body)
	resp, err := b.HTTP.Post(b.API+"/bot"+b.Token+"/"+method, "application/json", bytes.NewReader(data))
	if err != nil {
		return errors.New("telegram unreachable") // the URL holds the token; never echo it
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.OK {
		if env.Parameters.RetryAfter > 0 {
			time.Sleep(time.Duration(env.Parameters.RetryAfter+1) * time.Second)
		}
		return fmt.Errorf("telegram: %s", env.Description)
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// Send posts a message with optional buttons.
func (b *Bot) Send(chat int64, text string, rows [][]Button) {
	body := map[string]any{"chat_id": chat, "text": text, "disable_web_page_preview": true}
	if len(rows) > 0 {
		body["reply_markup"] = map[string]any{"inline_keyboard": rows}
	}
	if err := b.call("sendMessage", body, nil); err != nil {
		log.Printf("telegram send: %v", err)
	}
}

var actionLabel = map[string]string{
	"trust": "✅ It is fine", "kill": "⛔ Stop it", "quarantine": "🧺 Quarantine", "disable": "🚫 Disable", "update": "⬆️ Update now", "block": "🧱 Block IP",
}

var sevIcon = map[string]string{"info": "🔹", "low": "🔹", "medium": "🟠", "high": "🔴", "critical": "🚨"}

func findingText(d Device, f findingLike) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n%s · %s · %s\n\n", sevIcon[f.Severity], f.Title, strings.ToUpper(f.Severity), f.Label, d.Name())
	for _, w := range f.Why {
		sb.WriteString("• " + w + "\n")
	}
	if f.Path != "" {
		sb.WriteString("\n" + f.Path)
	}
	return sb.String()
}

type findingLike = collective.FindingSummary

func buttons(d Device, f findingLike) [][]Button {
	var row []Button
	for _, a := range f.Actions {
		if l, ok := actionLabel[a]; ok {
			row = append(row, Button{Text: l, Data: "a:" + d.Short() + ":" + f.ID + ":" + a})
		}
	}
	inv := []Button{{Text: "🔎 Investigate", Data: "i:" + d.Short() + ":" + f.ID}}
	if len(row) == 0 {
		return [][]Button{inv}
	}
	return [][]Button{row, inv}
}

// Deliver sends alerts and command results to linked chats.
func (b *Bot) Deliver(alerts []Alert, results []Result) {
	for _, a := range alerts {
		f := findingLike(a.Finding)
		for _, c := range a.Device.Chats {
			b.Send(c, findingText(a.Device, f), buttons(a.Device, f))
		}
	}
	for _, r := range results {
		icon := "✅"
		if !r.Result.OK {
			icon = "⚠️"
		}
		for _, c := range r.Device.Chats {
			b.Send(c, fmt.Sprintf("%s %s: %s", icon, r.Device.Name(), r.Result.Message), nil)
		}
	}
}

type update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		Text     string      `json:"text"`
		Caption  string      `json:"caption"`
		Document *tgDocument `json:"document"`
	} `json:"message"`
	Callback *struct {
		ID      string `json:"id"`
		Data    string `json:"data"`
		Message struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		} `json:"message"`
	} `json:"callback_query"`
}

// Poll handles updates until stop closes.
func (b *Bot) Poll(stop <-chan struct{}) {
	var offset int64
	for {
		select {
		case <-stop:
			return
		default:
		}
		var ups []update
		if err := b.call("getUpdates", map[string]any{"offset": offset, "timeout": 50, "allowed_updates": []string{"message", "callback_query"}}, &ups); err != nil {
			log.Printf("telegram poll: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}
		for _, u := range ups {
			offset = u.UpdateID + 1
			b.Handle(u)
		}
	}
}

const help = `(=^･ω･^=) I am the Mamochi bot.

Mamochi is a small guardian that lives on your computer, watches for threats and rogue AI agents, and learns from every other Mamochi.

To connect your computer:
1. Install Mamochi and run: mamochi link
2. Send me the code: /link CODE
3. Keep "mamochi watch" running

Then I will tell you here when something needs you, with buttons to act on it.

🐾 Got a sketchy DM, link, wallet address or file? Forward it to me and I will check it.

🎁 Earn Mochi points and invite friends: /points

/devices · /status · /findings · /stats · /check · /points · /unlink`

// Handle processes one update.
func (b *Bot) Handle(u update) {
	if c := u.Callback; c != nil {
		b.callback(c.ID, c.Message.Chat.ID, c.Data)
		return
	}
	if u.Message == nil {
		return
	}
	chat := u.Message.Chat.ID
	text := strings.TrimSpace(u.Message.Text)
	fields := strings.Fields(text)
	// Forward to Mochi: anything that is not a command, in a private chat.
	if (len(fields) == 0 || !strings.HasPrefix(fields[0], "/")) && u.Message.Chat.Type == "private" {
		if text == "" {
			text = strings.TrimSpace(u.Message.Caption)
		}
		b.forwarded(chat, text, u.Message.Document)
		return
	}
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(strings.SplitN(fields[0], "@", 2)[0])
	arg := ""
	if len(fields) > 1 {
		arg = fields[1]
	}
	switch cmd {
	case "/start":
		if code, ok := strings.CutPrefix(arg, "ref_"); ok {
			if ok, _ := b.Store.Refer(chat, code, time.Now()); ok {
				b.Send(chat, "🐾 A friend invited you. Link a Mamochi and keep it on guard for "+itoa(RefActiveDays)+" days: you both get "+itoa(PtsReferral)+" Mochi points.", nil)
			}
			b.Send(chat, help, nil)
			return
		}
		if arg != "" {
			b.link(chat, arg)
			return
		}
		b.Send(chat, help, nil)
	case "/help":
		b.Send(chat, help, nil)
	case "/link":
		if arg == "" {
			b.Send(chat, "Run 'mamochi link' on your computer, then send /link CODE here.", nil)
			return
		}
		b.link(chat, arg)
	case "/devices", "/status":
		b.devices(chat)
	case "/points", "/invite":
		b.points(chat)
	case "/findings":
		b.findings(chat)
	case "/stats":
		b.stats(chat)
	case "/unlink":
		b.unlink(chat, arg)
	case "/check":
		if len(fields) > 2 {
			b.forwarded(chat, strings.TrimSpace(strings.TrimPrefix(text, fields[0])), nil)
			return
		}
		b.check(chat, arg)
	}
}

func (b *Bot) check(chat int64, q string) {
	if b.Lookup == nil {
		return
	}
	if q == "" {
		b.Send(chat, "Send /check followed by a link, domain, wallet address, IP address or file hash (sha256).", nil)
		return
	}
	r := b.Lookup(q)
	if !r.Bad {
		b.Send(chat, "✅ Not on any of the lists Mamochi follows ("+r.Kind+").\nThat is not a guarantee it is safe: new scam sites appear every hour. If something feels off, do not connect your wallet.", nil)
		return
	}
	msg := "🚨 Known threat (" + r.Kind + ")\n"
	for _, m := range r.Matches {
		msg += "\n• " + m.Detail + " — " + m.Source
	}
	msg += "\n\nDo not open it, connect a wallet, or send funds."
	b.Send(chat, msg, nil)
}

func (b *Bot) link(chat int64, code string) {
	d, err := b.Store.Redeem(code, chat, time.Now())
	if err != nil {
		b.Send(chat, "Hmm. "+err.Error(), nil)
		return
	}
	b.Send(chat, fmt.Sprintf("(=^‿^=) Linked! I am now watching %s with you.\nAlerts about it will show up here. Try /status.", d.Name()), nil)
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func (b *Bot) devices(chat int64) {
	ds := b.Store.ChatDevices(chat)
	if len(ds) == 0 {
		b.Send(chat, "No devices linked yet. Run 'mamochi link' on your computer and send me the code.", nil)
		return
	}
	var sb strings.Builder
	for i, d := range ds {
		online := "🟢 online"
		if time.Since(d.LastSeen) > OnlineWindow {
			online = "⚪ offline"
		}
		face := d.Face
		if face == "" {
			face = "(=^･ω･^=)"
		}
		fmt.Fprintf(&sb, "%d. %s %s\n   %s · %s · %s · seen %s\n   %d open finding(s) · %d scans", i+1, face, d.Name(), online, d.Mood, d.OS, ago(d.LastSeen), len(d.Findings), d.Scans)
		if w := d.Watched; w != nil {
			fmt.Fprintf(&sb, "\n   watching %d programs, %d ports, %d startup entries", w["programs"], w["listeners"], w["autoruns"])
		}
		fmt.Fprintf(&sb, "\n   id %s\n\n", d.Short())
	}
	b.Send(chat, strings.TrimSpace(sb.String()), nil)
}

func (b *Bot) findings(chat int64) {
	ds := b.Store.ChatDevices(chat)
	sent := 0
	for _, d := range ds {
		fs := append([]findingLike(nil), toLike(d)...)
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) > severityRank(fs[j].Severity) })
		for _, f := range fs {
			if f.Title == "" || sent >= 10 {
				continue
			}
			b.Send(chat, findingText(d, f), buttons(d, f))
			sent++
		}
	}
	if sent == 0 {
		b.Send(chat, "(=^‿^=) Nothing open on your devices.", nil)
	}
}

func toLike(d Device) []findingLike {
	out := make([]findingLike, len(d.Findings))
	for i, f := range d.Findings {
		out[i] = findingLike(f)
	}
	return out
}

func (b *Bot) stats(chat int64) {
	st := b.Store.Stats(time.Now())
	msg := fmt.Sprintf("🌍 The Mamochi collective\n\n%d devices protected · %d online now\n%d countries\n%d detections total · %d in the last 24h\n%d confirmed malicious files · %d swarm alerts",
		st.Devices.Total, st.Devices.Online, countCountries(st.Countries), st.Detections.Total, st.Detections.Last24h, st.Collective.Malicious, st.Collective.Swarms)
	if len(st.Detections.ByLabel) > 0 {
		msg += "\n\nTop threats:"
		for i, l := range st.Detections.ByLabel {
			if i == 5 {
				break
			}
			msg += fmt.Sprintf("\n• %s: %d", l.Label, l.Count)
		}
	}
	var rows [][]Button
	if b.Site != "" {
		rows = [][]Button{{{Text: "🗺 Live threat map", URL: b.Site}}}
	}
	b.Send(chat, msg, rows)
}

func countCountries(cs []CountryStat) int {
	n := 0
	for _, c := range cs {
		if c.Devices > 0 && c.CC != "XX" {
			n++
		}
	}
	return n
}

func (b *Bot) unlink(chat int64, arg string) {
	ds := b.Store.ChatDevices(chat)
	if arg == "" {
		if len(ds) == 0 {
			b.Send(chat, "No devices linked.", nil)
			return
		}
		var rows [][]Button
		for _, d := range ds {
			rows = append(rows, []Button{{Text: "Unlink " + d.Name(), Data: "u:" + d.Short()}})
		}
		b.Send(chat, "Which device should I stop watching here?", rows)
		return
	}
	for i, d := range ds {
		if arg == d.Short() || arg == fmt.Sprint(i+1) {
			b.Store.Unlink(d.Short(), chat)
			b.Send(chat, "Unlinked "+d.Name()+". Mamochi keeps protecting it; alerts just stop coming here.", nil)
			return
		}
	}
	b.Send(chat, "I could not find that device. Send /unlink to pick from a list.", nil)
}

func (b *Bot) callback(id string, chat int64, data string) {
	_ = b.call("answerCallbackQuery", map[string]any{"callback_query_id": id}, nil)
	parts := strings.Split(data, ":")
	switch {
	case len(parts) == 2 && parts[0] == "u":
		b.unlink(chat, parts[1])
	case len(parts) == 3 && parts[0] == "i":
		b.investigate(chat, parts[1], parts[2])
	case len(parts) == 4 && parts[0] == "a":
		if _, ok := actionLabel[parts[3]]; !ok {
			return
		}
		d, err := b.Store.Queue(parts[1], chat, parts[2], parts[3])
		if err != nil {
			b.Send(chat, "Could not do that: "+err.Error(), nil)
			return
		}
		when := "within a few seconds"
		if time.Since(d.LastSeen) > OnlineWindow {
			when = "as soon as it comes back online"
		}
		b.Send(chat, fmt.Sprintf("👍 Sent to %s. It will act %s.", d.Name(), when), nil)
	}
}
