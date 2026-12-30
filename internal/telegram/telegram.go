// Package telegram is Mamochi's pocket console. The user creates their own
// bot with @BotFather and pairs one chat with a one-time code. Only that
// chat can see findings or approve actions.
package telegram

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/guard"
	"github.com/hernalfelix/mamochi/internal/state"
)

// Bot talks to the Telegram Bot API.
type Bot struct {
	Token string
	API   string // defaults to https://api.telegram.org
	HTTP  *http.Client
	Guard *guard.Guard
}

// New returns a bot for the guard's configured token.
func New(g *guard.Guard) (*Bot, error) {
	if g.Config.TelegramToken == "" {
		return nil, errors.New("no Telegram bot token set; run: mamochi telegram setup <token>")
	}
	return &Bot{Token: g.Config.TelegramToken, API: "https://api.telegram.org", HTTP: &http.Client{Timeout: 70 * time.Second}, Guard: g}, nil
}

// NewPairCode creates and stores a fresh one-time pairing code.
func NewPairCode(g *guard.Guard) (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	g.Config.PairCode = strings.ToUpper(hex.EncodeToString(b))
	return g.Config.PairCode, g.Dir.SaveConfig(g.Config)
}

type update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		Text string `json:"text"`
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

func (b *Bot) call(method string, body any, out any) error {
	data, _ := json.Marshal(body)
	resp, err := b.HTTP.Post(b.API+"/bot"+b.Token+"/"+method, "application/json", bytes.NewReader(data))
	if err != nil {
		return errors.New("telegram unreachable") // never echo the URL, it contains the token
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.OK {
		return fmt.Errorf("telegram: %s", env.Description)
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// Send posts a message, optionally with inline buttons.
func (b *Bot) Send(chat int64, text string, buttons [][]Button) error {
	body := map[string]any{"chat_id": chat, "text": text, "disable_web_page_preview": true}
	if len(buttons) > 0 {
		body["reply_markup"] = map[string]any{"inline_keyboard": buttons}
	}
	return b.call("sendMessage", body, nil)
}

// Button is an inline keyboard button.
type Button struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

var actionLabel = map[detect.Action]string{
	detect.Trust: "✅ It is fine", detect.Kill: "⛔ Stop it", detect.Quarantine: "🧺 Quarantine",
	detect.Disable: "🚫 Disable", detect.Review: "👀 I will check",
}

var severityIcon = map[detect.Severity]string{
	detect.Info: "🔹", detect.Low: "🔹", detect.Medium: "🟠", detect.High: "🔴", detect.Critical: "🚨",
}

// FindingText formats one finding for chat.
func FindingText(host string, f detect.Finding) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n%s · %s\n\n", severityIcon[f.Severity], f.Title, strings.ToUpper(f.Severity.String()), host)
	for _, w := range f.Why {
		sb.WriteString("• " + w + "\n")
	}
	if f.Path != "" {
		sb.WriteString("\n" + f.Path)
	}
	return sb.String()
}

func buttonsFor(f detect.Finding) [][]Button {
	var row []Button
	for _, a := range f.Actions {
		if a == detect.Review {
			continue
		}
		row = append(row, Button{Text: actionLabel[a], Data: "act:" + f.ID + ":" + string(a)})
	}
	return [][]Button{row}
}

// Notify sends new findings at or above the configured severity.
func (b *Bot) Notify(r state.Report, seen map[string]bool) {
	chat := b.Guard.Config.TelegramChat
	if chat == 0 {
		return
	}
	for _, f := range r.Findings {
		if f.Severity < b.Guard.Config.NotifyAt || seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		_ = b.Send(chat, FindingText(r.Host, f), buttonsFor(f))
	}
}

// Poll handles commands and button taps until stop is closed.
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
			time.Sleep(5 * time.Second)
			continue
		}
		for _, u := range ups {
			offset = u.UpdateID + 1
			b.handle(u)
		}
	}
}

func (b *Bot) handle(u update) {
	cfg := &b.Guard.Config
	if u.Message != nil {
		chat, text := u.Message.Chat.ID, strings.TrimSpace(u.Message.Text)
		if strings.HasPrefix(text, "/start") || strings.HasPrefix(text, "/pair") {
			code := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "/start"), "/pair")))
			if cfg.PairCode != "" && code == cfg.PairCode {
				cfg.TelegramChat, cfg.PairCode = chat, ""
				_ = b.Guard.Dir.SaveConfig(*cfg)
				_ = b.Send(chat, "(=^‿^=) Paired! I am your Mochi. I will tell you here when something on your computer needs you.\n\n/status · /scan · /findings", nil)
			} else if chat != cfg.TelegramChat {
				_ = b.Send(chat, "Send /pair CODE with the code shown by: mamochi telegram pair", nil)
			}
			return
		}
		if chat != cfg.TelegramChat {
			return // ignore everyone else
		}
		switch strings.Fields(text + " x")[0] {
		case "/status":
			r, _ := b.Guard.Dir.LoadReport()
			m := guard.MoodOf(r)
			_ = b.Send(chat, fmt.Sprintf("%s %s · level %d\n%s\n\nLast scan %s on %s. %d open finding(s). Collective knows %d bad file(s).", m.Face, m.State, m.Level, m.Line, guard.Since(r.At), r.Host, len(r.Findings), b.Guard.Intel.Known()), nil)
		case "/scan":
			r, err := b.Guard.Scan()
			if err != nil {
				_ = b.Send(chat, "Scan failed: "+err.Error(), nil)
				return
			}
			m := guard.MoodOf(r)
			_ = b.Send(chat, m.Face+" "+m.Line, nil)
			b.Notify(r, map[string]bool{})
		case "/findings":
			r, _ := b.Guard.Dir.LoadReport()
			if len(r.Findings) == 0 {
				_ = b.Send(chat, "(=^‿^=) Nothing open.", nil)
			}
			for _, f := range r.Findings {
				_ = b.Send(chat, FindingText(r.Host, f), buttonsFor(f))
			}
		}
		return
	}
	if c := u.Callback; c != nil {
		_ = b.call("answerCallbackQuery", map[string]any{"callback_query_id": c.ID}, nil)
		if c.Message.Chat.ID != cfg.TelegramChat {
			return
		}
		parts := strings.SplitN(c.Data, ":", 3)
		if len(parts) != 3 || parts[0] != "act" {
			return
		}
		msg, err := b.Guard.Act(parts[1], detect.Action(parts[2]))
		if err != nil {
			msg = "Could not do that: " + err.Error()
		}
		_ = b.Send(cfg.TelegramChat, msg, nil)
	}
}
