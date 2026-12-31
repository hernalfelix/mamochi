package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Mochi points: a reward system per Telegram user. Points are earned for
// protection that is hard to fake, and only once per user where a farm of
// devices would otherwise multiply them:
//
//   - a linked Mamochi active today: once per user per UTC day
//   - forwarding something that is on a threat list: per unique indicator,
//     a few times a day
//   - referrals: both people, once the friend's Mamochi has been active on
//     several different days
//
// What points unlock (access, discounts) is decided later.

const (
	PtsDaily       = 10
	PtsHunt        = 15
	MaxHuntsPerDay = 3
	PtsReferral    = 100
	RefActiveDays  = 3
	maxSeen        = 500
	maxLog         = 10
)

// Member is one Telegram user's points account.
type Member struct {
	Points     int             `json:"points"`
	Code       string          `json:"code"`
	ReferredBy int64           `json:"referredBy,omitempty"`
	RefPaid    bool            `json:"refPaid,omitempty"`
	Referrals  int             `json:"referrals,omitempty"`
	Days       int             `json:"days,omitempty"` // distinct active days
	LastDay    string          `json:"lastDay,omitempty"`
	HuntDay    string          `json:"huntDay,omitempty"`
	Hunts      int             `json:"hunts,omitempty"`
	Seen       map[string]bool `json:"seen,omitempty"` // hashed indicators already rewarded
	Log        []PointEvent    `json:"log,omitempty"`
	Joined     time.Time       `json:"joined"`
}

// PointEvent is one line of a member's recent history.
type PointEvent struct {
	At     time.Time `json:"at"`
	Points int       `json:"points"`
	Why    string    `json:"why"`
}

func refCode() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b)
}

// member returns (creating if needed) a user's account. Caller holds s.mu.
func (s *Store) member(user int64, now time.Time) (*Member, bool) {
	if s.Members == nil {
		s.Members = map[int64]*Member{}
	}
	m := s.Members[user]
	if m != nil {
		return m, false
	}
	m = &Member{Code: refCode(), Joined: now}
	for s.codeOwner(m.Code) != 0 {
		m.Code = refCode()
	}
	s.Members[user] = m
	s.dirty = true
	return m, true
}

func (s *Store) codeOwner(code string) int64 {
	for id, m := range s.Members {
		if m.Code == code {
			return id
		}
	}
	return 0
}

func (m *Member) add(pts int, why string, now time.Time) {
	m.Points += pts
	m.Log = append(m.Log, PointEvent{At: now, Points: pts, Why: why})
	if len(m.Log) > maxLog {
		m.Log = m.Log[len(m.Log)-maxLog:]
	}
}

// Refer records who invited a new user. It only works for someone the bot
// has not met before, and never for yourself.
func (s *Store) Refer(user int64, code string, now time.Time) (bool, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Members != nil && s.Members[user] != nil {
		return false, nil // existing users cannot be claimed later
	}
	owner := s.codeOwner(code)
	m, _ := s.member(user, now)
	if owner == 0 {
		return false, fmt.Errorf("that invite code is unknown")
	}
	if owner == user {
		return false, nil
	}
	m.ReferredBy = owner
	return true, nil
}

// activeToday credits a user whose linked Mamochi sent a heartbeat. Caller
// holds s.mu. It returns the users who earned points, for notifications.
func (s *Store) activeToday(user int64, now time.Time) []int64 {
	if user <= 0 { // groups and channels have negative ids; points are personal
		return nil
	}
	day := now.UTC().Format("2006-01-02")
	m, _ := s.member(user, now)
	if m.LastDay == day {
		return nil
	}
	m.LastDay = day
	m.Days++
	m.add(PtsDaily, "Mamochi on guard today", now)
	s.dirty = true
	if m.ReferredBy != 0 && !m.RefPaid && m.Days >= RefActiveDays {
		m.RefPaid = true
		m.add(PtsReferral, "joined with an invite", now)
		if r := s.Members[m.ReferredBy]; r != nil {
			r.Referrals++
			r.add(PtsReferral, "a friend you invited is protected", now)
			return []int64{m.ReferredBy}
		}
	}
	return nil
}

// Hunt credits a user for forwarding known-bad indicators. Each indicator
// counts once per user, and only a few times per day.
func (s *Store) Hunt(user int64, bad []string, now time.Time) int {
	if user <= 0 || len(bad) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _ := s.member(user, now)
	day := now.UTC().Format("2006-01-02")
	if m.HuntDay != day {
		m.HuntDay, m.Hunts = day, 0
	}
	if m.Seen == nil {
		m.Seen = map[string]bool{}
	}
	got := 0
	for _, b := range bad {
		if m.Hunts >= MaxHuntsPerDay {
			break
		}
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(b))))
		k := hex.EncodeToString(sum[:8])
		if m.Seen[k] {
			continue
		}
		if len(m.Seen) >= maxSeen {
			m.Seen = map[string]bool{}
		}
		m.Seen[k] = true
		m.Hunts++
		got += PtsHunt
	}
	if got > 0 {
		m.add(got, "caught a known threat", now)
		s.dirty = true
	}
	return got
}

// MemberView is a copy of a member's account plus derived numbers.
type MemberView struct {
	Member
	Pending int // invited friends not yet counted
}

// Points returns a user's account, creating it so they get an invite code.
func (s *Store) Points(user int64, now time.Time) MemberView {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, _ := s.member(user, now)
	v := MemberView{Member: *m}
	v.Log = append([]PointEvent(nil), m.Log...)
	v.Seen = nil
	for _, o := range s.Members {
		if o.ReferredBy == user && !o.RefPaid {
			v.Pending++
		}
	}
	return v
}

func (b *Bot) points(user int64) {
	if user <= 0 {
		b.Send(user, "Mochi points are personal. Message me directly and send /points.", nil)
		return
	}
	v := b.Store.Points(user, time.Now())
	var sb strings.Builder
	fmt.Fprintf(&sb, "🐾 Mochi points: %d\n\n", v.Points)
	fmt.Fprintf(&sb, "Earn points:\n• +%d each day your linked Mamochi is on guard\n• +%d when something you forward to me is a known threat (up to %d a day)\n• +%d for you and a friend you invite, once their Mamochi has been on guard %d days\n\n", PtsDaily, PtsHunt, MaxHuntsPerDay, PtsReferral, RefActiveDays)
	if b.Username != "" {
		fmt.Fprintf(&sb, "Your invite link:\nhttps://t.me/%s?start=ref_%s\n", b.Username, v.Code)
	} else {
		fmt.Fprintf(&sb, "Your invite code: %s\n", v.Code)
	}
	fmt.Fprintf(&sb, "Friends protected: %d", v.Referrals)
	if v.Pending > 0 {
		fmt.Fprintf(&sb, " (%d on the way)", v.Pending)
	}
	if len(v.Log) > 0 {
		sb.WriteString("\n\nRecent:")
		for i := len(v.Log) - 1; i >= 0 && i >= len(v.Log)-5; i-- {
			e := v.Log[i]
			fmt.Fprintf(&sb, "\n+%d %s (%s)", e.Points, e.Why, e.At.UTC().Format("Jan 2"))
		}
	}
	sb.WriteString("\n\nPoints will unlock perks and discounts. More soon.")
	b.Send(user, sb.String(), nil)
}
