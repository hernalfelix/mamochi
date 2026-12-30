package collective

import "time"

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
