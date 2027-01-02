package hub

import (
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
	"github.com/hernalfelix/mamochi/internal/intel"
)

// LookupResult answers "is this bad?" for the website and the bot.
type LookupResult struct {
	Query   string        `json:"query"`
	Kind    string        `json:"kind"`
	Bad     bool          `json:"bad"`
	Matches []intel.Match `json:"matches"`
}

// Lookup checks a value against intel and the collective.
func (s *Server) Lookup(q string) LookupResult {
	q = strings.TrimSpace(q)
	if len(q) > 500 {
		q = q[:500]
	}
	res := LookupResult{Query: q, Matches: []intel.Match{}}
	if q == "" {
		return res
	}
	if s.Intel != nil {
		res.Kind, res.Matches = s.Intel.Lookup(q)
	}
	if lq := strings.ToLower(q); len(lq) == 64 {
		res.Kind = "hash"
		feed := s.Store.Hashes.Feed(time.Now())
		for _, e := range feed.Malicious {
			if e.SHA256 == lq {
				res.Matches = append(res.Matches, intel.Match{Source: "Mamochi collective", Kind: "hash", Detail: "confirmed malicious by " + itoa(e.Devices) + " devices", Severity: "critical"})
			}
		}
	}
	res.Bad = len(res.Matches) > 0
	return res
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// clientKey identifies a caller for rate limiting without storing it.
func clientKey(r *http.Request) string {
	if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
		return ip
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return host
}

// limiter allows a burst of lookups per caller per minute. Keys live only
// in memory and are dropped every minute.
type limiter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.window) > time.Minute || l.counts == nil {
		l.window, l.counts = now, map[string]int{}
	}
	l.counts[key]++
	return l.counts[key] <= 30
}

//go:embed web
var webFS embed.FS

// Server is the hub HTTP API plus the public website.
type Server struct {
	Store *Store
	Bot   *Bot // nil when no Telegram token is configured
	// TrustCountryHeader uses Cloudflare's CF-IPCountry header for the
	// device country. Only enable it behind Cloudflare.
	TrustCountryHeader bool
	// Downloads is a folder of agent builds served at /download/.
	Downloads string
	// Intel is the trusted threat intel manager (optional).
	Intel *intel.Manager
	// Signals is the AI brain's queue (optional).
	Signals *SignalStore

	limiter limiter

	statsMu  sync.Mutex
	statsAt  time.Time
	statsRaw []byte
}

func (s *Server) botName() string {
	if s.Bot == nil {
		return ""
	}
	return s.Bot.Username
}

// Handler returns all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	site, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", siteHandler(site))
	if s.Downloads != "" {
		files := http.StripPrefix("/download/", http.FileServer(http.Dir(s.Downloads)))
		mux.HandleFunc("GET /download/", func(w http.ResponseWriter, r *http.Request) {
			// Always check for a newer build instead of serving a stale copy.
			w.Header().Set("Cache-Control", "no-cache")
			files.ServeHTTP(w, r)
		})
	}

	mux.HandleFunc("GET /v1/history", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=300")
		out := struct {
			intel.History
			Detections any `json:"detections"`
		}{}
		if s.Intel != nil {
			out.History = s.Intel.History()
		}
		out.Detections = s.Store.Stats(time.Now()).Daily
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /v1/feed", func(w http.ResponseWriter, r *http.Request) {
		f := s.Store.Hashes.Feed(time.Now())
		if s.Signals != nil {
			f.AI = s.Signals.AIFeed()
		}
		writeJSON(w, f)
	})
	if s.Signals != nil {
		s.signalRoutes(mux)
	}
	mux.HandleFunc("GET /v1/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=5")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.stats())
	})
	mux.HandleFunc("GET /v1/intel", func(w http.ResponseWriter, r *http.Request) {
		if s.Intel == nil {
			writeJSON(w, collective.IntelFeed{})
			return
		}
		body, etag := s.Intel.Feed()
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "public, max-age=300")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	mux.HandleFunc("GET /v1/intel/domain", func(w http.ResponseWriter, r *http.Request) {
		if s.Intel == nil {
			writeJSON(w, []collective.DomainMatch{})
			return
		}
		writeJSON(w, s.Intel.DomainPrefix(r.URL.Query().Get("prefix")))
	})
	mux.HandleFunc("GET /v1/lookup", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if !s.limiter.allow(clientKey(r), time.Now()) {
			http.Error(w, "slow down a little", http.StatusTooManyRequests)
			return
		}
		writeJSON(w, s.Lookup(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": true, "bot": s.botName()})
	})
	mux.HandleFunc("POST /v1/reports", func(w http.ResponseWriter, r *http.Request) {
		var rep collective.Report
		dev, ok := s.open(w, r, &rep)
		if !ok {
			return
		}
		if len(rep.Sightings) > 500 {
			http.Error(w, "too many sightings in one report", http.StatusRequestEntityTooLarge)
			return
		}
		rep.Device = dev
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]int{"accepted": s.Store.Hashes.Add(rep, time.Now())})
	})
	mux.HandleFunc("POST /v1/link", func(w http.ResponseWriter, r *http.Request) {
		dev, ok := s.open(w, r, nil)
		if !ok {
			return
		}
		if s.Bot == nil {
			http.Error(w, "this hub has no Telegram bot", http.StatusServiceUnavailable)
			return
		}
		code, exp := s.Store.NewCode(dev, time.Now())
		writeJSON(w, collective.LinkReply{Code: code, Bot: s.botName(), Expires: exp})
	})
	mux.HandleFunc("POST /v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var h collective.Heartbeat
		dev, ok := s.open(w, r, &h)
		if !ok {
			return
		}
		country := ""
		if s.TrustCountryHeader {
			country = r.Header.Get("CF-IPCountry")
		}
		reply, alerts, results := s.Store.Beat(dev, country, h, time.Now())
		reply.Bot = s.botName()
		if s.Bot != nil {
			go s.Bot.Deliver(alerts, results)
		}
		writeJSON(w, reply)
	})
	return securityHeaders(mux)
}

func (s *Server) open(w http.ResponseWriter, r *http.Request, out any) (string, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return "", false
	}
	dev, err := collective.Open(body, r.Header.Get("X-Mamochi-Signature"), time.Now(), out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return "", false
	}
	return dev, true
}

func (s *Server) stats() []byte {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if time.Since(s.statsAt) > 3*time.Second {
		st := s.Store.Stats(time.Now())
		if s.Intel != nil {
			sum := s.Intel.Summarize()
			st.Intel = &sum
		}
		b, err := json.Marshal(st)
		if err != nil {
			log.Printf("stats: %v", err)
			return []byte("{}")
		}
		s.statsRaw, s.statsAt = b, time.Now()
	}
	return s.statsRaw
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	_ = json.NewEncoder(w).Encode(v)
}

// SaveLoop persists the store every few seconds until stop closes.
func (s *Store) SaveLoop(stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := s.Save(); err != nil {
				log.Printf("save: %v", err)
			}
		case <-stop:
			_ = s.Save()
			return
		}
	}
}
