package collective

import (
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
)

// Heartbeat is what a device sends every few seconds while it watches.
//
// Anonymous fields (OS, mood, counts, finding labels and severities) feed the
// public statistics. Personal fields (Host, finding titles, reasons and
// paths) are only filled in once the device is linked to a Telegram chat,
// and are only shown in that chat.
type Heartbeat struct {
	Version  string            `json:"version"`
	OS       string            `json:"os"`
	Mood     string            `json:"mood"`
	Face     string            `json:"face"`
	Learning bool              `json:"learning"`
	Scans    int               `json:"scans"`
	Watched  map[string]int    `json:"watched,omitempty"`
	ScanAt   time.Time         `json:"scanAt"`
	Findings []FindingSummary  `json:"findings"`
	Results  []CommandResult   `json:"results,omitempty"`
	Host     string            `json:"host,omitempty"`
	Extra    map[string]string `json:"extra,omitempty"`
}

// FindingSummary is one open finding.
type FindingSummary struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Severity string   `json:"severity"`
	Title    string   `json:"title,omitempty"`
	Why      []string `json:"why,omitempty"`
	Path     string   `json:"path,omitempty"`
	SHA256   string   `json:"sha256,omitempty"`
	Actions  []string `json:"actions,omitempty"`
}

// HeartbeatReply tells the device whether it is linked and what to do.
type HeartbeatReply struct {
	Linked   bool      `json:"linked"`
	Bot      string    `json:"bot,omitempty"`
	Commands []Command `json:"commands,omitempty"`
}

// Command is an action a linked user chose in Telegram.
type Command struct {
	ID        string `json:"id"`
	FindingID string `json:"findingId"`
	Action    string `json:"action"`
}

// CommandResult reports how a command went.
type CommandResult struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// LinkReply carries a one-time link code.
type LinkReply struct {
	Code    string    `json:"code"`
	Bot     string    `json:"bot"`
	Expires time.Time `json:"expires"`
}

// IntelFeed is the part of the trusted threat intel that devices check
// locally: bad internet addresses, bad networks and malware hashes.
type IntelFeed struct {
	Generated time.Time     `json:"generated"`
	Sources   []IntelSource `json:"sources"`
	// Vulns are recently added actively exploited vulnerabilities. Devices
	// match them against their own software inventory locally.
	Vulns []detect.ExploitedVuln `json:"vulns,omitempty"`
}

// IntelSource is one list from one provider.
type IntelSource struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Kind     string     `json:"kind"`     // ip, cidr, hash
	Detail   string     `json:"detail"`   // what a match means, e.g. "botnet command server"
	Severity string     `json:"severity"` // low, medium, high, critical
	Items    []string   `json:"items,omitempty"`
	Hashes   []HashItem `json:"hashes,omitempty"`
}

// HashItem is a malware hash with its family name.
type HashItem struct {
	SHA256 string `json:"sha256"`
	Family string `json:"family,omitempty"`
}

// DomainMatch is returned by the privacy-preserving domain check: the
// device sends only the first characters of the domain's hash and compares
// full hashes itself.
type DomainMatch struct {
	Hash   string `json:"hash"`
	Source string `json:"source"`
	Detail string `json:"detail"`
}
