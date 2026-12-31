// Package respond carries out the fixes Mamochi offers. Every action is
// reversible where the OS allows it: quarantined files and disabled startup
// entries are moved, not deleted, and can be restored.
package respond

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// Record describes a quarantined or disabled item so it can be restored.
type Record struct {
	ID       string    `json:"id"`
	Original string    `json:"original"`
	Stored   string    `json:"stored"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
}

// Vault is the quarantine folder.
type Vault struct{ Dir string }

func (v Vault) index() string { return filepath.Join(v.Dir, "index.json") }

// List returns quarantined items.
func (v Vault) List() ([]Record, error) {
	data, err := os.ReadFile(v.index())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []Record
	return rs, json.Unmarshal(data, &rs)
}

func (v Vault) save(rs []Record) error {
	data, _ := json.MarshalIndent(rs, "", "  ")
	tmp := v.index() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.index())
}

// Quarantine moves a file into the vault and strips its execute bits so it
// cannot run from there.
func (v Vault) Quarantine(path, reason, kind string) (Record, error) {
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return Record{}, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return Record{}, err
	}
	if st.IsDir() {
		return Record{}, fmt.Errorf("%s is a folder; Mamochi only quarantines files", path)
	}
	id := fmt.Sprintf("%d", time.Now().UnixNano())
	stored := filepath.Join(v.Dir, id+".quarantine")
	if err := move(path, stored); err != nil {
		return Record{}, err
	}
	_ = os.Chmod(stored, 0o400)
	r := Record{ID: id, Original: path, Stored: stored, Reason: reason, At: time.Now().UTC(), Kind: kind}
	rs, _ := v.List()
	return r, v.save(append(rs, r))
}

// Restore puts a quarantined item back where it was.
func (v Vault) Restore(id string) (Record, error) {
	rs, err := v.List()
	if err != nil {
		return Record{}, err
	}
	for i, r := range rs {
		if r.ID != id {
			continue
		}
		if r.Kind == "block" {
			if err := unblock(r); err != nil {
				return Record{}, err
			}
			return r, v.save(append(rs[:i:i], rs[i+1:]...))
		}
		if _, err := os.Lstat(r.Original); err == nil {
			return Record{}, fmt.Errorf("%s exists again; move it away before restoring", r.Original)
		}
		if err := os.MkdirAll(filepath.Dir(r.Original), 0o755); err != nil {
			return Record{}, err
		}
		_ = os.Chmod(r.Stored, 0o600)
		if err := move(r.Stored, r.Original); err != nil {
			return Record{}, err
		}
		return r, v.save(append(rs[:i:i], rs[i+1:]...))
	}
	return Record{}, fmt.Errorf("no quarantined item %s", id)
}

// Disable turns off a file-based startup entry (autostart .desktop, launchd
// plist, systemd unit link, Startup-folder shortcut) by quarantining it.
// Registry Run keys are handled by DisableRunKey on Windows.
func (v Vault) Disable(source, name string) (Record, error) {
	path := source
	if st, err := os.Stat(source); err == nil && st.IsDir() {
		path = filepath.Join(source, name)
	}
	return v.Quarantine(path, "startup entry "+name, "autorun")
}

// Kill stops a process after checking it is still the same program.
func Kill(pid int32, exe string) error {
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("process %d is no longer running", pid)
	}
	if exe != "" {
		if now, _ := p.Exe(); now != exe {
			return fmt.Errorf("process %d is now %q, not %q; not stopping it", pid, now, exe)
		}
	}
	if pid == int32(os.Getpid()) {
		return errors.New("Mamochi will not stop itself")
	}
	return p.Kill()
}

func move(from, to string) error {
	if err := os.Rename(from, to); err == nil {
		return nil
	}
	// Different volume: copy then remove.
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.WriteFile(to, data, 0o600); err != nil {
		return err
	}
	return os.Remove(from)
}
