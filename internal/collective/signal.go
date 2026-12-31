package collective

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Signal is a compact, scrubbed description of something suspicious a
// device saw. It never carries file contents, user names, host names, home
// folders or private addresses. The hub dedupes signals by fingerprint so
// each unique thing is analysed once, however many devices report it.
type Signal struct {
	Kind     string   `json:"kind"`               // baseline change kind
	Category string   `json:"category,omitempty"` // detector category
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Why      []string `json:"why,omitempty"`
	Program  string   `json:"program,omitempty"` // executable base name
	SHA256   string   `json:"sha256,omitempty"`
	OS       string   `json:"os,omitempty"`
}

// Fingerprint identifies a signal across devices: same kind, same file,
// same program and the same scrubbed title are the same thing.
func (s Signal) Fingerprint() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{s.Kind, strings.ToLower(s.SHA256), strings.ToLower(s.Program), s.Title}, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// Scrubber removes personal details from text before it leaves the device.
type Scrubber struct {
	repl []string // pairs: old, new (longest first)
}

var (
	privIPv4  = regexp.MustCompile(`\b(10|127|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254)(\.\d{1,3}){1,3}\b`)
	emailRe   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	homeRe    = regexp.MustCompile(`(?i)(/home/|/Users/|C:\\Users\\)[^/\\\s"']+`)
	ipv6Local = regexp.MustCompile(`(?i)\b(fe80|fd[0-9a-f]{2}|fc[0-9a-f]{2}):[0-9a-f:]+\b`)
)

// NewScrubber builds a scrubber for this device.
func NewScrubber() *Scrubber {
	s := &Scrubber{}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		s.repl = append(s.repl, home, "<home>")
	}
	if u, err := user.Current(); err == nil && len(u.Username) > 2 {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		if len(name) > 2 {
			s.repl = append(s.repl, name, "<user>")
		}
	}
	if h, err := os.Hostname(); err == nil && len(h) > 2 {
		s.repl = append(s.repl, h, "<host>")
		if i := strings.IndexByte(h, '.'); i > 2 {
			s.repl = append(s.repl, h[:i], "<host>")
		}
	}
	return s
}

// ScrubberFor builds a scrubber for text from another device, given words
// that identify it (its host name, for example).
func ScrubberFor(words ...string) *Scrubber {
	s := &Scrubber{}
	for _, w := range words {
		if len(w) > 2 {
			s.repl = append(s.repl, w, "<host>")
		}
	}
	return s
}

// Text scrubs one string.
func (s *Scrubber) Text(t string) string {
	for i := 0; i+1 < len(s.repl); i += 2 {
		t = replaceFold(t, s.repl[i], s.repl[i+1])
	}
	t = homeRe.ReplaceAllString(t, "<home>")
	t = emailRe.ReplaceAllString(t, "<email>")
	t = privIPv4.ReplaceAllString(t, "<lan>")
	t = ipv6Local.ReplaceAllString(t, "<lan>")
	if len(t) > 300 {
		t = t[:300] + "…"
	}
	return t
}

func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	lo, lold := strings.ToLower(s), strings.ToLower(old)
	var b strings.Builder
	for {
		i := strings.Index(lo, lold)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(repl)
		s, lo = s[i+len(old):], lo[i+len(old):]
	}
}

// Scrub returns a copy of sig with every text field scrubbed.
func (s *Scrubber) Scrub(sig Signal) Signal {
	sig.Title = s.Text(sig.Title)
	sig.Program = s.Text(filepath.Base(sig.Program))
	why := make([]string, 0, len(sig.Why))
	for i, w := range sig.Why {
		if i == 4 {
			break
		}
		why = append(why, s.Text(w))
	}
	sig.Why = why
	return sig
}

// SealedBatch is a batch of signals encrypted to the hub's signal key with
// X25519 + HKDF-SHA256 + AES-256-GCM. Only the hub can open it.
type SealedBatch struct {
	EPK   string `json:"epk"`   // ephemeral public key, base64
	Nonce string `json:"nonce"` // base64
	Data  string `json:"data"`  // base64 ciphertext
}

const signalInfo = "mamochi signals v1"

func batchKey(shared, epk, hub []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, append(append([]byte{}, epk...), hub...), signalInfo, 32)
}

// SealSignals encrypts signals to the hub public key.
func SealSignals(hubPub []byte, sigs []Signal) (SealedBatch, error) {
	pub, err := ecdh.X25519().NewPublicKey(hubPub)
	if err != nil {
		return SealedBatch{}, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SealedBatch{}, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return SealedBatch{}, err
	}
	key, err := batchKey(shared, eph.PublicKey().Bytes(), hubPub)
	if err != nil {
		return SealedBatch{}, err
	}
	plain, err := json.Marshal(sigs)
	if err != nil {
		return SealedBatch{}, err
	}
	ct, nonce, err := gcmSeal(key, plain)
	if err != nil {
		return SealedBatch{}, err
	}
	enc := base64.StdEncoding.EncodeToString
	return SealedBatch{EPK: enc(eph.PublicKey().Bytes()), Nonce: enc(nonce), Data: enc(ct)}, nil
}

// OpenSignals decrypts a batch with the hub private key.
func OpenSignals(priv *ecdh.PrivateKey, b SealedBatch) ([]Signal, error) {
	dec := base64.StdEncoding.DecodeString
	epk, err1 := dec(b.EPK)
	nonce, err2 := dec(b.Nonce)
	ct, err3 := dec(b.Data)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(epk)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := batchKey(shared, epk, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	plain, err := GCMOpen(key, nonce, ct)
	if err != nil {
		return nil, err
	}
	var sigs []Signal
	return sigs, json.Unmarshal(plain, &sigs)
}

func gcmSeal(key, plain []byte) (ct, nonce []byte, err error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return g.Seal(nil, nonce, plain, nil), nonce, nil
}

// GCMSeal encrypts with AES-256-GCM and returns nonce||ciphertext.
func GCMSeal(key, plain []byte) ([]byte, error) {
	ct, nonce, err := gcmSeal(key, plain)
	if err != nil {
		return nil, err
	}
	return append(nonce, ct...), nil
}

// GCMOpen decrypts. With a nil nonce, the nonce is read from the front of ct.
func GCMOpen(key, nonce, ct []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if nonce == nil {
		if len(ct) < g.NonceSize() {
			return nil, errors.New("ciphertext too short")
		}
		nonce, ct = ct[:g.NonceSize()], ct[g.NonceSize():]
	}
	return g.Open(nil, nonce, ct, nil)
}

// MaxSignalsPerBatch caps one upload.
const MaxSignalsPerBatch = 50

// SignalReply tells the device which signals already have verdicts.
type SignalReply struct {
	Accepted int `json:"accepted"`
	New      int `json:"new"` // signals the hub had never seen before
}

type signalKeyCache struct {
	mu  sync.Mutex
	key []byte
	at  time.Time
}

var hubKeys = map[string]*signalKeyCache{}
var hubKeysMu sync.Mutex

// SignalKey fetches the hub's public signal key (cached for a day).
func (c *Client) SignalKey() ([]byte, error) {
	hubKeysMu.Lock()
	kc := hubKeys[c.Hub]
	if kc == nil {
		kc = &signalKeyCache{}
		hubKeys[c.Hub] = kc
	}
	hubKeysMu.Unlock()
	kc.mu.Lock()
	defer kc.mu.Unlock()
	if kc.key != nil && time.Since(kc.at) < 24*time.Hour {
		return kc.key, nil
	}
	resp, err := c.HTTP.Get(c.Hub + "/v1/signal-key")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hub answered %s", resp.Status)
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(out.Key)
	if err != nil || len(k) != 32 {
		return nil, errors.New("hub sent a bad signal key")
	}
	kc.key, kc.at = k, time.Now()
	return k, nil
}

// SendSignals encrypts and sends signals. The envelope is still signed by
// the device key, so the hub can count distinct devices without learning
// anything else about them.
func (c *Client) SendSignals(sigs []Signal) (SignalReply, error) {
	var r SignalReply
	if c.Hub == "" || len(sigs) == 0 {
		return r, nil
	}
	if len(sigs) > MaxSignalsPerBatch {
		sigs = sigs[:MaxSignalsPerBatch]
	}
	k, err := c.SignalKey()
	if err != nil {
		return r, err
	}
	b, err := SealSignals(k, sigs)
	if err != nil {
		return r, err
	}
	return r, c.post("/v1/signals", b, &r)
}

// AIEntry is a hash the collective AI judged malicious with high confidence.
type AIEntry struct {
	SHA256     string  `json:"sha256"`
	Family     string  `json:"family,omitempty"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	Devices    int     `json:"devices"`
}

// IsPrivateAddr reports whether an address is local or private.
func IsPrivateAddr(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}
