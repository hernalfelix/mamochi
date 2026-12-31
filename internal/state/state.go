// Package state keeps Mamochi's files in one per-user folder: settings, the
// learned baseline, the latest findings, the quarantine vault and the
// collective identity.
package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/hernalfelix/mamochi/internal/detect"
)

// Config is user-editable settings.
type Config struct {
	// HubURL is the Mamochi hub: Telegram alerts, the shared threat feed and
	// anonymous statistics. Empty keeps Mamochi fully offline.
	HubURL string `json:"hubUrl"`
	// ShareSightings sends hashes of new programs and downloads to the
	// collective so swarms can be spotted. Hashes only, never files.
	ShareSightings bool `json:"shareSightings"`
	// Name is how this device is shown in Telegram (default: its host name).
	Name string `json:"name,omitempty"`
	// ProtectedDirs are folders under file integrity monitoring.
	ProtectedDirs []string `json:"protectedDirs,omitempty"`
	// Offline is set when the user turned the hub off on purpose.
	Offline bool `json:"offline,omitempty"`
	// IntervalSeconds between scans in watch mode.
	IntervalSeconds int `json:"intervalSeconds"`
}

// Report is the latest scan result.
type Report struct {
	At       time.Time        `json:"at"`
	Host     string           `json:"host"`
	OS       string           `json:"os"`
	Learning bool             `json:"learning"`
	Scans    int              `json:"scans"`
	Findings []detect.Finding `json:"findings"`
	Watched  map[string]int   `json:"watched"`
	Errors   []string         `json:"errors,omitempty"`
}

// Dir is Mamochi's state folder.
type Dir string

// Default returns the per-user state folder, or MAMOCHI_HOME if set.
func Default() Dir {
	if d := os.Getenv("MAMOCHI_HOME"); d != "" {
		return Dir(d)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	return Dir(filepath.Join(base, "mamochi"))
}

func (d Dir) path(name string) string { return filepath.Join(string(d), name) }

// Baseline is the baseline file path.
func (d Dir) Baseline() string { return d.path("baseline.json") }

// Vault is the quarantine folder.
func (d Dir) Vault() string { return d.path("quarantine") }

// Intel is the cached trusted intel feed.
func (d Dir) Intel() string { return d.path("intel.json") }

// Feed is the cached collective feed.
func (d Dir) Feed() string { return d.path("feed.json") }

// LoadConfig reads settings, creating defaults on first run.
func (d Dir) LoadConfig() (Config, error) {
	c := Config{IntervalSeconds: 60}
	err := readJSON(d.path("config.json"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return c, d.SaveConfig(c)
	}
	return c, err
}

// SaveConfig writes settings with owner-only permissions.
func (d Dir) SaveConfig(c Config) error { return writeJSON(d.path("config.json"), c) }

// LoadReport returns the latest report.
func (d Dir) LoadReport() (Report, error) {
	var r Report
	return r, readJSON(d.path("report.json"), &r)
}

// SaveReport stores the latest report.
func (d Dir) SaveReport(r Report) error { return writeJSON(d.path("report.json"), r) }

// Identity returns the device's collective signing key, creating it once.
// It identifies this Mamochi to the hub without revealing who owns it.
func (d Dir) Identity() (ed25519.PrivateKey, error) {
	p := d.path("identity.key")
	if b, err := os.ReadFile(p); err == nil {
		seed, err := hex.DecodeString(string(b))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("identity.key is corrupt")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return nil, err
	}
	return key, os.WriteFile(p, []byte(hex.EncodeToString(key.Seed())), 0o600)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
