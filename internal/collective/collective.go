// Package collective is how Mamochis learn from each other. Each device
// signs short reports (file hashes only, never files or personal data) and
// sends them to a hub. The hub publishes a feed: hashes that enough
// independent Mamochis confirmed as malicious, and new hashes that appeared
// on many devices in a short time, which is how swarm campaigns look from
// the outside. The feed carries a root hash so it can be anchored on chain
// and checked by anyone.
package collective

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Verdict values a device can report.
const (
	Malicious = "malicious" // the user confirmed it as bad (quarantined or killed)
	Seen      = "seen"      // a new program or download appeared on this device
)

// Sighting is one hash in a report.
type Sighting struct {
	SHA256  string `json:"sha256"`
	Verdict string `json:"verdict"`
	Kind    string `json:"kind"` // program, download, autorun
}

// Report is a batch of sightings. Device is filled in by the hub from the
// signed envelope.
type Report struct {
	Device    string     `json:"-"`
	Sightings []Sighting `json:"sightings"`
}

// Entry is one hash in the feed.
type Entry struct {
	SHA256    string    `json:"sha256"`
	Reports   int       `json:"reports"`
	Devices   int       `json:"devices"`
	FirstSeen time.Time `json:"firstSeen"`
}

// Feed is what devices download.
type Feed struct {
	Generated time.Time `json:"generated"`
	Threshold int       `json:"threshold"`
	Malicious []Entry   `json:"malicious"`
	Swarms    []Entry   `json:"swarms"`
	Root      string    `json:"root"`
	// AI lists hashes the collective AI judged malicious. They are not part
	// of Root, which only covers hashes confirmed by devices.
	AI []AIEntry `json:"ai,omitempty"`
}

// Root is the sha256 over the sorted malicious hashes, the value that can be
// anchored on chain.
func Root(malicious []Entry) string {
	hs := make([]string, len(malicious))
	for i, e := range malicious {
		hs[i] = e.SHA256
	}
	sort.Strings(hs)
	sum := sha256.Sum256([]byte(strings.Join(hs, "\n")))
	return hex.EncodeToString(sum[:])
}

// Envelope wraps every signed message a device sends.
type Envelope struct {
	Device  string          `json:"device"` // hex ed25519 public key
	At      time.Time       `json:"at"`
	Payload json.RawMessage `json:"payload"`
}

// MaxSkew is how far a message's time may be from the hub's clock. It
// limits replaying old messages.
const MaxSkew = 15 * time.Minute

// Seal signs payload as this device. The signature goes in the
// X-Mamochi-Signature header.
func Seal(key ed25519.PrivateKey, payload any) ([]byte, string, error) {
	p, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	body, err := json.Marshal(Envelope{Device: DeviceID(key), At: time.Now().UTC(), Payload: p})
	if err != nil {
		return nil, "", err
	}
	return body, hex.EncodeToString(ed25519.Sign(key, body)), nil
}

// DeviceID is the public identity of a device key.
func DeviceID(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Open verifies a sealed message and decodes its payload into out. It
// returns the sending device.
func Open(body []byte, sig string, now time.Time, out any) (string, error) {
	var e Envelope
	if err := json.Unmarshal(body, &e); err != nil {
		return "", err
	}
	pub, err := hex.DecodeString(e.Device)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("bad device key")
	}
	s, err := hex.DecodeString(sig)
	if err != nil || !ed25519.Verify(pub, body, s) {
		return "", errors.New("bad signature")
	}
	if d := now.Sub(e.At); d > MaxSkew || d < -MaxSkew {
		return "", errors.New("message time is too far from the hub clock")
	}
	if out != nil {
		if err := json.Unmarshal(e.Payload, out); err != nil {
			return "", err
		}
	}
	return e.Device, nil
}

// Client talks to a hub and caches the feed for offline use.
type Client struct {
	Hub   string
	Key   ed25519.PrivateKey
	Cache string
	HTTP  *http.Client

	mu  sync.RWMutex
	bad map[string]int
	ai  map[string]AIEntry

	intel     *intelIndex
	intelAt   time.Time
	intelPath string
	intelETag string
}

// NewClient loads any cached feed.
func NewClient(hub string, key ed25519.PrivateKey, cache string) *Client {
	c := &Client{Hub: strings.TrimRight(hub, "/"), Key: key, Cache: cache, HTTP: &http.Client{Timeout: 15 * time.Second}}
	if b, err := os.ReadFile(cache); err == nil {
		var f Feed
		if json.Unmarshal(b, &f) == nil {
			c.load(f)
		}
	}
	return c
}

func (c *Client) load(f Feed) {
	bad := make(map[string]int, len(f.Malicious))
	for _, e := range f.Malicious {
		bad[e.SHA256] = e.Devices
	}
	ai := make(map[string]AIEntry, len(f.AI))
	for _, e := range f.AI {
		if e.Confidence >= 0.85 {
			ai[strings.ToLower(e.SHA256)] = e
		}
	}
	c.mu.Lock()
	c.bad, c.ai = bad, ai
	c.mu.Unlock()
}

// Verdict implements detect.Intel.
func (c *Client) Verdict(h string) (bool, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.bad[h]
	return ok, n
}

// Known returns how many malicious hashes the cached feed holds.
func (c *Client) Known() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.bad)
}

// Pull downloads the latest feed and caches it.
func (c *Client) Pull() (Feed, error) {
	var f Feed
	if c.Hub == "" {
		return f, errors.New("no collective hub configured")
	}
	resp, err := c.HTTP.Get(c.Hub + "/v1/feed")
	if err != nil {
		return f, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return f, fmt.Errorf("hub answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, err
	}
	if Root(f.Malicious) != f.Root {
		return f, errors.New("feed root does not match its contents; ignoring it")
	}
	c.load(f)
	_ = os.WriteFile(c.Cache, b, 0o600)
	return f, nil
}

// Push sends a signed report.
func (c *Client) Push(s []Sighting) error {
	if c.Hub == "" || len(s) == 0 {
		return nil
	}
	return c.post("/v1/reports", Report{Sightings: s}, nil)
}

// post seals payload, sends it and decodes the JSON answer into out.
func (c *Client) post(path string, payload, out any) error {
	if c.Hub == "" {
		return errors.New("no collective hub configured")
	}
	body, sig, err := Seal(c.Key, payload)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(http.MethodPost, c.Hub+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Mamochi-Signature", sig)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("hub answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
	}
	return nil
}

// LinkCode asks the hub for a one-time code to link this device to a
// Telegram chat.
func (c *Client) LinkCode() (LinkReply, error) {
	var r LinkReply
	return r, c.post("/v1/link", struct{}{}, &r)
}

// Beat sends a heartbeat and returns commands waiting for this device.
func (c *Client) Beat(h Heartbeat) (HeartbeatReply, error) {
	var r HeartbeatReply
	return r, c.post("/v1/heartbeat", h, &r)
}
