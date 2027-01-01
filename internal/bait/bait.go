// Package bait plants fake wallet and key files and notices when a program
// opens one. Nothing on a healthy computer has a reason to read them, so a
// touch is a strong sign of an infostealer or an AI agent gone astray.
//
// The contents are random and useless on purpose: the seed phrase is not a
// valid phrase, the private key is one digit short and the wallet is noise,
// so nobody can ever send money to them by accident.
package bait

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Touch is one program opening one bait file.
type Touch struct {
	Path string
	At   time.Time
	// Who describes the program, when the system could tell. PID is 0 otherwise.
	PID     int32
	Started int64 // start time in ms, so a reused PID is never mistaken for it
	Exe     string
	Args    []string
	Parents []Proc // nearest first
}

// Proc is a program further up the process tree.
type Proc struct {
	Name    string
	Exe     string
	Cmdline string
}

// Planted is one bait file Mamochi created.
type Planted struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Set is the list of planted files, kept in Mamochi's state folder.
type Set struct {
	Index string // path of bait.json
}

// Load returns the planted files; none when bait is off.
func (s Set) Load() ([]Planted, error) {
	b, err := os.ReadFile(s.Index)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ps []Planted
	return ps, json.Unmarshal(b, &ps)
}

func (s Set) save(ps []Planted) error {
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Index), 0o700); err != nil {
		return err
	}
	tmp := s.Index + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Index)
}

type recipe struct {
	path string
	data []byte
}

// recipes avoids every path a real wallet or tool uses by default, so no
// program can pick up a fake key and work with it.
func recipes(home string) []recipe {
	dir := home
	if st, err := os.Stat(filepath.Join(home, "Documents")); err == nil && st.IsDir() {
		dir = filepath.Join(home, "Documents")
	}
	dir = filepath.Join(dir, "wallet-backup")
	return []recipe{
		{filepath.Join(dir, "seed-phrase.txt"), []byte(seedPhrase())},
		{filepath.Join(dir, "wallet.dat"), randomBytes(12288)},
		{filepath.Join(home, ".wallet-backup", "keystore.json"), []byte(keystore())},
		{filepath.Join(home, ".env.backup"), []byte(dotenv())},
	}
}

// Plant creates the bait files under home. Files that already exist are
// never touched.
func (s Set) Plant(home string) ([]Planted, error) {
	old, err := s.Load()
	if err != nil {
		return nil, err
	}
	var ps []Planted
	have := map[string]bool{}
	for _, p := range old {
		if _, err := os.Lstat(p.Path); err == nil {
			ps = append(ps, p)
			have[p.Path] = true
		}
	}
	for _, r := range recipes(home) {
		if have[r.path] {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
			continue
		}
		f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			continue // exists already, or not writable
		}
		_, werr := f.Write(r.data)
		if cerr := f.Close(); werr != nil || cerr != nil {
			_ = os.Remove(r.path)
			continue
		}
		// A backup that was made a while ago looks more natural.
		then := time.Now().Add(-time.Duration(40+randInt(200)) * 24 * time.Hour)
		_ = os.Chtimes(r.path, then, then)
		sum := sha256.Sum256(r.data)
		ps = append(ps, Planted{Path: r.path, SHA256: hex.EncodeToString(sum[:])})
	}
	if len(ps) == 0 {
		return nil, errors.New("could not create any bait file")
	}
	return ps, s.save(ps)
}

// Remove deletes the bait files. A file somebody changed is left alone and
// returned, because it may hold something real by now.
func (s Set) Remove() (kept []string, err error) {
	ps, err := s.Load()
	if err != nil {
		return nil, err
	}
	// Forget them first, so a running Mamochi stops watching.
	if err := os.Remove(s.Index); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, p := range ps {
		b, err := os.ReadFile(p.Path)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != p.SHA256 || os.Remove(p.Path) != nil {
			kept = append(kept, p.Path)
			continue
		}
		if filepath.Base(filepath.Dir(p.Path)) == "wallet-backup" || filepath.Base(filepath.Dir(p.Path)) == ".wallet-backup" {
			_ = os.Remove(filepath.Dir(p.Path)) // only succeeds when empty
		}
	}
	return kept, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func randInt(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

var (
	words = strings.Fields("abandon acoustic basket bridge canyon carbon dolphin elder famous galaxy hazard inherit jungle kitchen lemon magnet noble orbit panther quantum rhythm saddle timber umbrella velvet whisper yellow zebra")
	// notInWordlist are not BIP-39 words, which makes the phrase invalid in
	// every wallet.
	notInWordlist = []string{"lantern", "willow", "pebble", "cedar"}
)

func seedPhrase() string {
	out := make([]string, 12)
	for i := range out {
		out[i] = words[randInt(int64(len(words)))]
	}
	out[randInt(12)] = notInWordlist[randInt(int64(len(notInWordlist)))]
	return "recovery phrase, do not share\n\n" + strings.Join(out, " ") + "\n"
}

func keystore() string {
	h := func(n int) string { return hex.EncodeToString(randomBytes(n)) }
	return fmt.Sprintf(`{"version":3,"address":"%s","crypto":{"cipher":"aes-128-ctr","ciphertext":"%s","cipherparams":{"iv":"%s"},"kdf":"scrypt","kdfparams":{"dklen":32,"n":262144,"p":1,"r":8,"salt":"%s"},"mac":"%s"}}`+"\n",
		h(20), h(32), h(16), h(32), h(32))
}

func dotenv() string {
	return "NODE_ENV=production\nDB_PASSWORD=" + hex.EncodeToString(randomBytes(12)) +
		"\nPRIVATE_KEY=0x" + hex.EncodeToString(randomBytes(32))[:63] + "\n"
}
