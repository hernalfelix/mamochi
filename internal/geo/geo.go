// Package geo maps IPv4 addresses to countries for the public threat map,
// using the free DB-IP Lite country database (CC BY 4.0, attribution to
// DB-IP.com). Only the hub uses it; devices never send their addresses.
package geo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Attribution must be shown wherever the data is used.
const (
	Attribution     = "IP Geolocation by DB-IP"
	AttributionLink = "https://db-ip.com"
)

type span struct {
	start, end uint32
	cc         [2]byte
}

// DB is a country lookup table. The zero value answers "" for everything.
type DB struct {
	mu    sync.RWMutex
	spans []span
	month string
}

// Parse reads a DB-IP country CSV (optionally gzipped): start,end,country.
// IPv6 rows are skipped.
func Parse(r io.Reader) ([]span, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, 1<<16)
	}
	var out []span
	sc := bufio.NewScanner(br)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ",")
		if len(parts) < 3 || len(parts[2]) != 2 || strings.Contains(parts[0], ":") {
			continue
		}
		a, err1 := netip.ParseAddr(parts[0])
		b, err2 := netip.ParseAddr(parts[1])
		if err1 != nil || err2 != nil || !a.Is4() || !b.Is4() {
			continue
		}
		cc := strings.ToUpper(parts[2])
		if cc == "ZZ" {
			continue
		}
		out = append(out, span{u32(a), u32(b), [2]byte{cc[0], cc[1]}})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IPv4 rows")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out, nil
}

func u32(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

// Country returns the ISO code for an IPv4 address, or "".
func (d *DB) Country(a netip.Addr) string {
	if d == nil || !a.Is4() {
		return ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	x := u32(a)
	i := sort.Search(len(d.spans), func(i int) bool { return d.spans[i].start > x }) - 1
	if i < 0 || x > d.spans[i].end {
		return ""
	}
	return string(d.spans[i].cc[:])
}

// CountryOf parses s (address or CIDR, first address used) and looks it up.
func (d *DB) CountryOf(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil {
		return d.Country(p.Addr())
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return d.Country(a)
	}
	return ""
}

// Ready reports whether a database is loaded.
func (d *DB) Ready() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.spans) > 0
}

func (d *DB) set(s []span, month string) {
	d.mu.Lock()
	d.spans, d.month = s, month
	d.mu.Unlock()
}

// Keep loads the cached database from dir and downloads this month's file
// when missing, checking once a day. onChange runs after each new load.
func (d *DB) Keep(dir string, client *http.Client, stop <-chan struct{}, onChange func()) {
	path := filepath.Join(dir, "dbip-country-lite.csv.gz")
	if f, err := os.Open(path); err == nil {
		if s, err := Parse(f); err == nil {
			month, _ := os.ReadFile(path + ".month")
			d.set(s, strings.TrimSpace(string(month)))
			onChange()
		}
		f.Close()
	}
	for {
		d.mu.RLock()
		month := d.month
		d.mu.RUnlock()
		now := time.Now().UTC()
		if month != now.Format("2006-01") {
			// The new month's file appears early in the month; fall back to the
			// previous one so a fresh hub still gets a map.
			for _, m := range []string{now.Format("2006-01"), now.AddDate(0, -1, 0).Format("2006-01")} {
				if m == month {
					break
				}
				if err := d.fetch(client, m, path); err == nil {
					onChange()
					break
				} else {
					log.Printf("geo %s: %v", m, err)
				}
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func (d *DB) fetch(client *http.Client, month, path string) error {
	req, _ := http.NewRequest(http.MethodGet, "https://download.db-ip.com/free/dbip-country-lite-"+month+".csv.gz", nil)
	req.Header.Set("User-Agent", "mamochi-hub/1 (+https://github.com/hernalfelix/mamochi)")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	s, err := Parse(bytes.NewReader(b))
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, path)
		_ = os.WriteFile(path+".month", []byte(month), 0o600)
	}
	d.set(s, month)
	return nil
}

// Load builds a database from a DB-IP country CSV.
func Load(r io.Reader) (*DB, error) {
	s, err := Parse(r)
	if err != nil {
		return nil, err
	}
	d := &DB{}
	d.set(s, "")
	return d, nil
}
