package hub

import (
	"sort"
	"time"

	"github.com/hernalfelix/mamochi/internal/intel"
)

// Stats is the public, anonymous view used by the threat map.
type Stats struct {
	Generated  time.Time      `json:"generated"`
	Devices    DeviceStats    `json:"devices"`
	Countries  []CountryStat  `json:"countries"`
	Detections DetectStats    `json:"detections"`
	Daily      []DayStat      `json:"daily"`
	Recent     []Event        `json:"recent"`
	Collective CollStats      `json:"collective"`
	Intel      *intel.Summary `json:"intel,omitempty"`
}

// DeviceStats counts devices.
type DeviceStats struct {
	Total     int            `json:"total"`
	Active24h int            `json:"active24h"`
	Online    int            `json:"online"`
	Learning  int            `json:"learning"`
	Linked    int            `json:"linked"`
	ByOS      map[string]int `json:"byOS"`
	Watched   map[string]int `json:"watched"`
}

// CountryStat is one country on the map.
type CountryStat struct {
	CC         string `json:"cc"`
	Devices    int    `json:"devices"`
	Online     int    `json:"online"`
	Detections int    `json:"detections"`
}

// DetectStats summarises detections.
type DetectStats struct {
	Total      int            `json:"total"`
	Last24h    int            `json:"last24h"`
	BySeverity map[string]int `json:"bySeverity"`
	ByLabel    []LabelStat    `json:"byLabel"`
	Open       int            `json:"open"`
}

// LabelStat counts one threat kind.
type LabelStat struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// DayStat is one day of detections.
type DayStat struct {
	Date       string         `json:"date"`
	BySeverity map[string]int `json:"bySeverity"`
}

// CollStats describes the shared threat feed.
type CollStats struct {
	Malicious int    `json:"malicious"`
	Swarms    int    `json:"swarms"`
	Tracked   int    `json:"tracked"`
	Threshold int    `json:"threshold"`
	Root      string `json:"root"`
}

// OnlineWindow is how recent a heartbeat must be to count as online.
const OnlineWindow = 3 * time.Minute

// Stats computes the public statistics.
func (s *Store) Stats(now time.Time) Stats {
	feed := s.Hashes.Feed(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Generated: now.UTC()}
	st.Devices.ByOS = map[string]int{}
	st.Devices.Watched = map[string]int{}
	cc := map[string]*CountryStat{}
	get := func(c string) *CountryStat {
		if cc[c] == nil {
			cc[c] = &CountryStat{CC: c}
		}
		return cc[c]
	}
	for _, d := range s.Devices {
		if d.LastSeen.IsZero() {
			continue // asked for a link code but never reported
		}
		st.Devices.Total++
		c := get(d.Country)
		c.Devices++
		if now.Sub(d.LastSeen) < 24*time.Hour {
			st.Devices.Active24h++
			st.Detections.Open += len(d.Findings)
			for k, v := range d.Watched {
				st.Devices.Watched[k] += v
			}
		}
		if now.Sub(d.LastSeen) < OnlineWindow {
			st.Devices.Online++
			c.Online++
		}
		if d.Learning {
			st.Devices.Learning++
		}
		if len(d.Chats) > 0 {
			st.Devices.Linked++
		}
		if d.OS != "" {
			st.Devices.ByOS[d.OS]++
		}
	}
	for c, n := range s.ByCC {
		get(c).Detections = n
	}
	for _, c := range cc {
		st.Countries = append(st.Countries, *c)
	}
	sort.Slice(st.Countries, func(i, j int) bool { return st.Countries[i].Devices > st.Countries[j].Devices })

	st.Detections.Total = s.Total
	st.Detections.BySeverity = map[string]int{}
	for _, sev := range s.Daily {
		for k, v := range sev {
			st.Detections.BySeverity[k] += v
		}
	}
	for l, n := range s.Labels {
		st.Detections.ByLabel = append(st.Detections.ByLabel, LabelStat{l, n})
	}
	sort.Slice(st.Detections.ByLabel, func(i, j int) bool {
		a, b := st.Detections.ByLabel[i], st.Detections.ByLabel[j]
		return a.Count > b.Count || (a.Count == b.Count && a.Label < b.Label)
	})
	for i := len(s.Events) - 1; i >= 0; i-- {
		e := s.Events[i]
		if now.Sub(e.At) < 24*time.Hour {
			st.Detections.Last24h++
		}
		if len(st.Recent) < 60 {
			st.Recent = append(st.Recent, e)
		}
	}
	for i := 13; i >= 0; i-- {
		day := now.UTC().AddDate(0, 0, -i).Format("2006-01-02")
		m := map[string]int{}
		for k, v := range s.Daily[day] {
			m[k] = v
		}
		st.Daily = append(st.Daily, DayStat{Date: day, BySeverity: m})
	}
	st.Collective = CollStats{Malicious: len(feed.Malicious), Swarms: len(feed.Swarms), Tracked: s.Hashes.Size(), Threshold: feed.Threshold, Root: feed.Root}
	return st
}
