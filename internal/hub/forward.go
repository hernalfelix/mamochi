package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Forward to Mochi: a user forwards (or pastes) a suspicious message, link,
// wallet address or file to the bot in a private chat. The bot checks every
// indicator in it against threat intel at once, then asks the brain for a
// plain-words verdict. Nothing is stored beyond the investigation queue.

var (
	reURL   = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"']+`)
	reHost  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b`)
	reEVM   = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reIPv4  = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reSHA   = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	fileExt = regexp.MustCompile(`(?i)\.(exe|msi|dll|scr|bat|cmd|ps1|vbs|js|jar|apk|dmg|pkg|sh|zip|rar|7z|iso|lnk|docm|xlsm)$`)
)

// maxForwardFile is the largest file the bot downloads to fingerprint
// (Telegram's own bot download limit is 20 MB).
const maxForwardFile = 20 << 20

type tgDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
	FileSize int64  `json:"file_size"`
}

// indicators pulls checkable values out of free text, at most max of them.
func indicators(text string, max int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimRight(s, ".,;:!?)]}")
		k := strings.ToLower(s)
		if s == "" || seen[k] || len(out) >= max {
			return
		}
		seen[k] = true
		out = append(out, s)
	}
	for _, u := range reURL.FindAllString(text, -1) {
		add(u)
		if p, err := url.Parse(strings.TrimRight(u, ".,;:!?)]}")); err == nil && p.Hostname() != "" {
			seen[strings.ToLower(p.Hostname())] = true
		}
	}
	rest := reURL.ReplaceAllString(text, " ")
	for _, re := range []*regexp.Regexp{reEVM, reSHA, reIPv4} {
		for _, m := range re.FindAllString(rest, -1) {
			add(m)
		}
		rest = re.ReplaceAllString(rest, " ")
	}
	for _, h := range reHost.FindAllString(rest, -1) {
		if fileExt.MatchString(h) || strings.Count(h, ".") > 6 {
			continue // "setup.exe" is a file name, not a site
		}
		add(h)
	}
	return out
}

func (b *Bot) forwarded(chat int64, text string, doc *tgDocument) {
	text = strings.TrimSpace(text)
	if len(text) > 4000 {
		text = text[:4000]
	}
	var facts, badItems []string
	bad := 0
	if b.Lookup != nil {
		for _, q := range indicators(text, 10) {
			r := b.Lookup(q)
			if r.Bad {
				bad++
				badItems = append(badItems, q)
				for _, m := range r.Matches {
					facts = append(facts, "🚨 "+q+" is a known threat: "+m.Detail+" ("+m.Source+")")
				}
			} else {
				facts = append(facts, "Not on our threat lists: "+q)
			}
		}
	}
	if doc != nil {
		name := clipText(doc.FileName, 80)
		facts = append(facts, "Attached file: "+orDash(name))
		if fileExt.MatchString(doc.FileName) {
			facts = append(facts, "This file type can run code or hide code ("+strings.ToLower(fileExt.FindString(doc.FileName))+").")
		}
		if sum, err := b.fileHash(doc); err != nil {
			facts = append(facts, "Could not fingerprint the file: "+err.Error())
		} else {
			facts = append(facts, "File fingerprint (sha256): "+sum)
			if b.Lookup != nil {
				if r := b.Lookup(sum); r.Bad {
					bad++
					badItems = append(badItems, sum)
					for _, m := range r.Matches {
						facts = append(facts, "🚨 The file is known malware: "+m.Detail+" ("+m.Source+")")
					}
				} else {
					facts = append(facts, "The file is not on our threat lists.")
				}
			}
			if b.Signals != nil {
				if n, v := b.Signals.signalsForHash(sum); v != nil {
					facts = append(facts, fmt.Sprintf("Brain verdict on this file: %s (%.0f%%): %s", v.Verdict, v.Confidence*100, v.Reason))
				} else if n > 0 {
					facts = append(facts, fmt.Sprintf("Seen by %d Mamochi device(s).", n))
				}
			}
		}
	}
	if text == "" && doc == nil {
		return
	}
	head := "🐾 Mochi is checking this…"
	if bad > 0 {
		head = "🚨 Careful: this contains something on our threat lists."
	}
	msg := head
	if len(facts) > 0 {
		msg += "\n\n• " + strings.Join(facts, "\n• ")
	}
	if pts := b.Store.Hunt(chat, badItems, time.Now()); pts > 0 {
		msg += fmt.Sprintf("\n\n🎁 +%d Mochi points for the catch. Thanks for keeping everyone safer.", pts)
	}
	if b.Signals == nil {
		b.Send(chat, msg, nil)
		return
	}
	sc := collective.ScrubberFor()
	why := []string{}
	if text != "" {
		why = append(why, sc.Text(text))
	}
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	inv := &Investigation{
		Chat: chat, Kind: "forward", OS: "telegram", Facts: facts, Created: time.Now(),
		Finding: collective.FindingSummary{ID: "fwd-" + hex.EncodeToString(id), Label: "forwarded", Title: "Forwarded message", Why: why},
	}
	if err := b.Signals.addInvestigation(inv); err != nil {
		b.Send(chat, msg+"\n\n"+err.Error(), nil)
		return
	}
	b.Send(chat, msg+"\n\n🧠 The brain is reading it, usually under a minute…", nil)
}

// fileHash downloads a forwarded file to fingerprint it. The bytes are
// hashed while streaming and never written to disk.
func (b *Bot) fileHash(doc *tgDocument) (string, error) {
	if doc.FileSize > maxForwardFile {
		return "", fmt.Errorf("it is larger than 20 MB")
	}
	var f struct {
		FilePath string `json:"file_path"`
	}
	if err := b.call("getFile", map[string]any{"file_id": doc.FileID}, &f); err != nil || f.FilePath == "" {
		return "", fmt.Errorf("telegram did not hand it over")
	}
	resp, err := b.HTTP.Get(b.API + "/file/bot" + b.Token + "/" + f.FilePath)
	if err != nil {
		return "", fmt.Errorf("download failed") // the URL holds the token; never echo it
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download failed")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(resp.Body, maxForwardFile+1)); err != nil {
		return "", fmt.Errorf("download failed")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
