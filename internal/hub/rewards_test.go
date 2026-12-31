package hub

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

func TestPointsDailyAndReferral(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "hub.json"))
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	alice := s.Points(100, day)
	if ok, _ := s.Refer(100, alice.Code, day); ok {
		t.Fatal("existing users cannot be referred, not even by themselves")
	}
	if ok, err := s.Refer(200, alice.Code, day); !ok || err != nil {
		t.Fatalf("new user via invite: %v %v", ok, err)
	}
	if ok, _ := s.Refer(200, alice.Code, day); ok {
		t.Fatal("an invite is claimed once")
	}
	if _, err := s.Refer(300, "NOPE99", day); err == nil {
		t.Fatal("unknown codes are refused")
	}

	// Bob links two devices and one group chat; points are per user, per day.
	link := func(dev string, chats ...int64) {
		s.mu.Lock()
		s.touch(dev, day).Chats = chats
		s.mu.Unlock()
	}
	link("devbob1", 200, -5)
	link("devbob2", 200)
	for d := 0; d < RefActiveDays; d++ {
		now := day.Add(time.Duration(d) * 24 * time.Hour)
		for i := 0; i < 3; i++ {
			s.Beat("devbob1", "DE", collective.Heartbeat{OS: "linux"}, now)
			s.Beat("devbob2", "DE", collective.Heartbeat{OS: "linux"}, now.Add(time.Minute))
		}
		if d < RefActiveDays-1 && s.Points(100, now).Points != 0 {
			t.Fatal("the referrer is paid only after the friend's active days")
		}
	}
	bob, alice := s.Points(200, day), s.Points(100, day)
	if bob.Points != RefActiveDays*PtsDaily+PtsReferral || bob.Days != RefActiveDays {
		t.Fatalf("bob: %+v", bob)
	}
	if alice.Points != PtsReferral || alice.Referrals != 1 || alice.Pending != 0 {
		t.Fatalf("alice: %+v", alice)
	}
	if s.Members[-5] != nil {
		t.Fatal("group chats do not earn points")
	}
}

func TestHuntPoints(t *testing.T) {
	s, _ := Open("")
	now := time.Now()
	if got := s.Hunt(7, []string{"evil.xyz", "EVIL.xyz "}, now); got != PtsHunt {
		t.Fatalf("one unique indicator, got %d", got)
	}
	if got := s.Hunt(7, []string{"evil.xyz"}, now); got != 0 {
		t.Fatal("the same indicator pays once")
	}
	if got := s.Hunt(7, []string{"a.xyz", "b.xyz", "c.xyz"}, now); got != (MaxHuntsPerDay-1)*PtsHunt {
		t.Fatalf("daily cap, got %d", got)
	}
	if got := s.Hunt(7, []string{"d.xyz"}, now.Add(24*time.Hour)); got != PtsHunt {
		t.Fatal("the cap resets the next day")
	}
	if s.Hunt(-3, []string{"x.xyz"}, now) != 0 {
		t.Fatal("groups do not earn")
	}
}

func TestPointsCommandAndForwardReward(t *testing.T) {
	srv, tg, _ := setup(t)
	srv.Bot.Lookup = func(q string) LookupResult {
		return LookupResult{Bad: strings.Contains(q, "drainer.xyz")}
	}
	srv.Bot.Handle(private(9, "claim now https://drainer.xyz/claim"))
	waitFor(t, func() bool { return contains(tg.texts(), "+15 Mochi points") })
	srv.Bot.Handle(private(9, "/points"))
	waitFor(t, func() bool { return contains(tg.texts(), "Mochi points: 15") })
	if !contains(tg.texts(), "https://t.me/MamochiTestBot?start=ref_") {
		t.Fatal("points show the invite link")
	}
}
