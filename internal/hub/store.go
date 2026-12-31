// Package hub is the central Mamochi service: it links devices to Telegram
// chats, relays alerts and actions, keeps the collective threat feed and
// publishes anonymous statistics for the threat map.
package hub

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

// Device is what the hub knows about one Mamochi.
type Device struct {
	ID        string                      `json:"id"`
	Country   string                      `json:"country"`
	OS        string                      `json:"os"`
	Version   string                      `json:"version"`
	Host      string                      `json:"host,omitempty"`
	FirstSeen time.Time                   `json:"firstSeen"`
	LastSeen  time.Time                   `json:"lastSeen"`
	ScanAt    time.Time                   `json:"scanAt"`
	Mood      string                      `json:"mood"`
	Face      string                      `json:"face"`
	Learning  bool                        `json:"learning"`
	Scans     int                         `json:"scans"`
	Watched   map[string]int              `json:"watched,omitempty"`
	Findings  []collective.FindingSummary `json:"findings"`
	Chats     []int64                     `json:"chats,omitempty"`
	Pending   []collective.Command        `json:"pending,omitempty"`
	Counted   map[string]time.Time        `json:"counted,omitempty"` // finding ids already in stats
	Alerted   map[string]time.Time        `json:"alerted,omitempty"` // finding ids already sent to chats
	// Recent keeps alerted findings after they close so Investigate still works.
	Recent []collective.FindingSummary `json:"recent,omitempty"`
}

const recentKeep = 50

func (d *Device) remember(f collective.FindingSummary) {
	out := []collective.FindingSummary{f}
	for _, r := range d.Recent {
		if r.ID != f.ID && len(out) < recentKeep {
			out = append(out, r)
		}
	}
	d.Recent = out
}

// Short is the handle used in Telegram buttons and commands.
func (d *Device) Short() string { return d.ID[:10] }

// Name is how the device is shown to its owner.
func (d *Device) Name() string {
	if d.Host != "" {
		return d.Host
	}
	return "device " + d.ID[:6]
}

// Event is one anonymous detection for the public map.
type Event struct {
	At       time.Time `json:"at"`
	Country  string    `json:"country"`
	Label    string    `json:"label"`
	Severity string    `json:"severity"`
	OS       string    `json:"os"`
}

type linkCode struct {
	Device  string    `json:"device"`
	Expires time.Time `json:"expires"`
}

// Store is the hub state.
type Store struct {
	Path string

	mu      sync.Mutex
	dirty   bool
	Devices map[string]*Device        `json:"devices"`
	Codes   map[string]linkCode       `json:"codes"`
	Events  []Event                   `json:"events"` // newest last, capped
	Daily   map[string]map[string]int `json:"daily"`  // date -> severity -> count
	Labels  map[string]int            `json:"labels"`
	ByCC    map[string]int            `json:"byCountry"` // detections per country
	Total   int                       `json:"total"`
	Members map[int64]*Member         `json:"members,omitempty"` // Mochi points per Telegram user

	Hashes *collective.HubStore `json:"-"`
}

// MaxEvents caps the recent-events log.
const MaxEvents = 2000

// Open loads or creates the store. Hashes are kept next to it.
func Open(path string) (*Store, error) {
	s := &Store{Path: path}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			if err := json.Unmarshal(b, s); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if s.Devices == nil {
		s.Devices = map[string]*Device{}
	}
	if s.Codes == nil {
		s.Codes = map[string]linkCode{}
	}
	if s.Daily == nil {
		s.Daily = map[string]map[string]int{}
	}
	if s.Labels == nil {
		s.Labels = map[string]int{}
	}
	if s.ByCC == nil {
		s.ByCC = map[string]int{}
	}
	hp := ""
	if path != "" {
		hp = strings.TrimSuffix(path, ".json") + "-hashes.json"
	}
	s.Hashes = collective.NewHub(hp)
	return s, nil
}

// Save writes the store if it changed.
func (s *Store) Save() error {
	s.mu.Lock()
	if !s.dirty || s.Path == "" {
		s.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(s)
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// NewCode creates a one-time link code for a device.
func (s *Store) NewCode(device string, now time.Time) (string, time.Time) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	code, exp := string(b), now.Add(10*time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, l := range s.Codes {
		if now.After(l.Expires) || l.Device == device {
			delete(s.Codes, c)
		}
	}
	s.Codes[code] = linkCode{Device: device, Expires: exp}
	s.touch(device, now)
	s.dirty = true
	return code, exp
}

// Redeem links a chat to the device behind a code.
func (s *Store) Redeem(code string, chat int64, now time.Time) (*Device, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.Codes[code]
	if !ok || now.After(l.Expires) {
		return nil, errors.New("that code is unknown or expired. Run 'mamochi link' again for a fresh one")
	}
	delete(s.Codes, code)
	d := s.touch(l.Device, now)
	for _, c := range d.Chats {
		if c == chat {
			return d, nil
		}
	}
	d.Chats = append(d.Chats, chat)
	d.Alerted = map[string]time.Time{} // send current findings to the new chat
	s.dirty = true
	return d, nil
}

// Unlink removes a chat from a device.
func (s *Store) Unlink(short string, chat int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.Devices {
		if d.Short() != short {
			continue
		}
		keep := d.Chats[:0]
		found := false
		for _, c := range d.Chats {
			if c == chat {
				found = true
				continue
			}
			keep = append(keep, c)
		}
		d.Chats = keep
		if len(d.Chats) == 0 {
			d.Host, d.Pending = "", nil
		}
		s.dirty = true
		return found
	}
	return false
}

func (s *Store) touch(id string, now time.Time) *Device {
	d := s.Devices[id]
	if d == nil {
		d = &Device{ID: id, FirstSeen: now, Country: "XX"}
		s.Devices[id] = d
	}
	return d
}

// Alert is a finding to send to a device's chats.
type Alert struct {
	Device  Device
	Finding collective.FindingSummary
}

// Result is a command result to send to a device's chats.
type Result struct {
	Device Device
	Result collective.CommandResult
}

// Beat records a heartbeat. It returns the reply for the device, plus new
// alerts and command results for the bot to deliver.
func (s *Store) Beat(id, country string, h collective.Heartbeat, now time.Time) (collective.HeartbeatReply, []Alert, []Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.touch(id, now)
	d.LastSeen = now
	if len(country) == 2 && country != "T1" {
		d.Country = strings.ToUpper(country)
	}
	d.OS, d.Version, d.Mood, d.Face = clip(h.OS, 20), clip(h.Version, 30), clip(h.Mood, 20), clip(h.Face, 20)
	d.Learning, d.Scans, d.Watched, d.ScanAt = h.Learning, h.Scans, h.Watched, h.ScanAt
	linked := len(d.Chats) > 0
	for _, c := range d.Chats {
		s.activeToday(c, now)
	}
	if linked {
		d.Host = clip(h.Host, 60)
	}
	if len(h.Findings) > 200 {
		h.Findings = h.Findings[:200]
	}
	d.Findings = h.Findings
	s.dirty = true

	if d.Counted == nil {
		d.Counted = map[string]time.Time{}
	}
	if d.Alerted == nil {
		d.Alerted = map[string]time.Time{}
	}
	var alerts []Alert
	for _, f := range h.Findings {
		if _, ok := d.Counted[f.ID]; !ok && f.ID != "" {
			d.Counted[f.ID] = now
			s.count(Event{At: now, Country: d.Country, Label: clip(f.Label, 40), Severity: clip(f.Severity, 10), OS: d.OS})
		}
		if linked && severityRank(f.Severity) >= 2 && f.Title != "" {
			if _, ok := d.Alerted[f.ID]; !ok {
				d.Alerted[f.ID] = now
				d.remember(f)
				alerts = append(alerts, Alert{Device: *d, Finding: f})
			}
		}
	}
	prune(d.Counted, now)
	prune(d.Alerted, now)

	var results []Result
	for _, r := range h.Results {
		keep := d.Pending[:0]
		for _, c := range d.Pending {
			if c.ID != r.ID {
				keep = append(keep, c)
			}
		}
		d.Pending = keep
		if linked {
			results = append(results, Result{Device: *d, Result: r})
		}
	}
	reply := collective.HeartbeatReply{Linked: linked, Commands: append([]collective.Command(nil), d.Pending...)}
	return reply, alerts, results
}

func (s *Store) count(e Event) {
	s.Total++
	s.Labels[e.Label]++
	s.ByCC[e.Country]++
	day := e.At.UTC().Format("2006-01-02")
	if s.Daily[day] == nil {
		s.Daily[day] = map[string]int{}
	}
	s.Daily[day][e.Severity]++
	s.Events = append(s.Events, e)
	if len(s.Events) > MaxEvents {
		s.Events = s.Events[len(s.Events)-MaxEvents:]
	}
}

// Queue adds a command for a device if the chat is linked to it.
func (s *Store) Queue(short string, chat int64, findingID, action string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.Devices {
		if d.Short() != short {
			continue
		}
		if !hasChat(d, chat) {
			return nil, errors.New("this chat is not linked to that device")
		}
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		d.Pending = append(d.Pending, collective.Command{ID: hexs(b), FindingID: findingID, Action: action})
		if len(d.Pending) > 20 {
			d.Pending = d.Pending[len(d.Pending)-20:]
		}
		s.dirty = true
		cp := *d
		return &cp, nil
	}
	return nil, errors.New("device not found")
}

// Finding returns a device's finding for a chat linked to that device.
func (s *Store) Finding(short string, chat int64, findingID string) (Device, collective.FindingSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.Devices {
		if d.Short() != short {
			continue
		}
		if !hasChat(d, chat) {
			return Device{}, collective.FindingSummary{}, errors.New("this chat is not linked to that device")
		}
		for _, f := range d.Findings {
			if f.ID == findingID {
				return *d, f, nil
			}
		}
		for _, f := range d.Recent {
			if f.ID == findingID {
				return *d, f, nil
			}
		}
		return *d, collective.FindingSummary{}, errors.New("that alert is too old to investigate")
	}
	return Device{}, collective.FindingSummary{}, errors.New("device not found")
}

// ChatDevices lists the devices linked to a chat.
func (s *Store) ChatDevices(chat int64) []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Device
	for _, d := range s.Devices {
		if hasChat(d, chat) {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out
}

func hasChat(d *Device, chat int64) bool {
	for _, c := range d.Chats {
		if c == chat {
			return true
		}
	}
	return false
}

func prune(m map[string]time.Time, now time.Time) {
	for k, t := range m {
		if now.Sub(t) > 30*24*time.Hour {
			delete(m, k)
		}
	}
}

func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}
