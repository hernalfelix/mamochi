package intel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// historyDays is how many daily points are kept.
const historyDays = 90

// DayPoint is one day of threat intel on the map. ByCountry holds
// [attackers, botnet servers] per country at the latest update that day.
type DayPoint struct {
	Date      string            `json:"date"`
	Attack    int               `json:"attack"`
	Botnet    int               `json:"botnet"`
	NewAttack int               `json:"newAttack"`
	NewBotnet int               `json:"newBotnet"`
	ByCountry map[string][2]int `json:"byCountry"`
}

// Month counts vulnerabilities added to the exploited catalog in a month.
type Month struct {
	Month      string `json:"month"`
	Count      int    `json:"count"`
	Ransomware int    `json:"ransomware"`
}

// Vendor counts exploited vulnerabilities per vendor.
type Vendor struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// History is the long view behind the map.
type History struct {
	Days       []DayPoint `json:"days"`
	KEVMonthly []Month    `json:"kevMonthly"`
	KEVVendors []Vendor   `json:"kevVendors"`
	// Since is the first day of map history.
	Since string `json:"since,omitempty"`
}

func (m *Manager) historyPath() string { return filepath.Join(m.Dir, "history.json") }

func (m *Manager) loadHistory() {
	if m.Dir == "" {
		return
	}
	b, err := os.ReadFile(m.historyPath())
	if err != nil {
		return
	}
	var days []DayPoint
	if json.Unmarshal(b, &days) == nil {
		m.mu.Lock()
		m.days = days
		m.mu.Unlock()
	}
}

// recordDayLocked updates today's point. Called with m.mu held for writing.
func (m *Manager) recordDayLocked(now time.Time) {
	if m.geoBy == nil {
		return
	}
	date := now.UTC().Format("2006-01-02")
	p := DayPoint{Date: date, ByCountry: map[string][2]int{}}
	for cc, n := range m.geoBy[MapAttack] {
		v := p.ByCountry[cc]
		v[0] = n
		p.ByCountry[cc] = v
		p.Attack += n
	}
	for cc, n := range m.geoBy[MapBotnet] {
		v := p.ByCountry[cc]
		v[1] = n
		p.ByCountry[cc] = v
		p.Botnet += n
	}
	for _, b := range m.batches {
		if b.at.UTC().Format("2006-01-02") != date {
			continue
		}
		if b.class == MapAttack {
			p.NewAttack += b.added
		} else {
			p.NewBotnet += b.added
		}
	}
	if n := len(m.days); n > 0 && m.days[n-1].Date == date {
		// Keep counts of new listings that happened before a restart.
		if m.days[n-1].NewAttack > p.NewAttack {
			p.NewAttack = m.days[n-1].NewAttack
		}
		if m.days[n-1].NewBotnet > p.NewBotnet {
			p.NewBotnet = m.days[n-1].NewBotnet
		}
		m.days[n-1] = p
	} else {
		m.days = append(m.days, p)
	}
	if len(m.days) > historyDays {
		m.days = append([]DayPoint(nil), m.days[len(m.days)-historyDays:]...)
	}
	if m.Dir != "" {
		if b, err := json.Marshal(m.days); err == nil {
			_ = os.MkdirAll(m.Dir, 0o700)
			tmp := m.historyPath() + ".tmp"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, m.historyPath())
			}
		}
	}
}

// History returns daily map points plus the exploited-vulnerability
// history, which goes back years because every catalog entry is dated.
func (m *Manager) History() History {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := History{Days: append([]DayPoint{}, m.days...), KEVMonthly: []Month{}, KEVVendors: []Vendor{}}
	if len(h.Days) > 0 {
		h.Since = h.Days[0].Date
	}
	months := map[string]*Month{}
	vendors := map[string]int{}
	cut := time.Now().UTC().AddDate(-2, 0, 0).Format("2006-01")
	for _, l := range m.data {
		if l.src.Kind != KindVuln {
			continue
		}
		for _, v := range l.parsed.Vulns {
			if len(v.Added) < 7 {
				continue
			}
			vendors[v.Vendor]++
			mo := v.Added[:7]
			if mo < cut {
				continue
			}
			x := months[mo]
			if x == nil {
				x = &Month{Month: mo}
				months[mo] = x
			}
			x.Count++
			if v.Ransomware {
				x.Ransomware++
			}
		}
	}
	for _, x := range months {
		h.KEVMonthly = append(h.KEVMonthly, *x)
	}
	sort.Slice(h.KEVMonthly, func(i, j int) bool { return h.KEVMonthly[i].Month < h.KEVMonthly[j].Month })
	for k, n := range vendors {
		h.KEVVendors = append(h.KEVVendors, Vendor{k, n})
	}
	sort.Slice(h.KEVVendors, func(i, j int) bool {
		return h.KEVVendors[i].Count > h.KEVVendors[j].Count || (h.KEVVendors[i].Count == h.KEVVendors[j].Count && h.KEVVendors[i].Name < h.KEVVendors[j].Name)
	})
	if len(h.KEVVendors) > 12 {
		h.KEVVendors = h.KEVVendors[:12]
	}
	return h
}
