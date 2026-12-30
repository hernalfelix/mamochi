package hub

import (
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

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
	mux.Handle("GET /", http.FileServerFS(site))
	if s.Downloads != "" {
		mux.Handle("GET /download/", http.StripPrefix("/download/", http.FileServer(http.Dir(s.Downloads))))
	}

	mux.HandleFunc("GET /v1/feed", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Store.Hashes.Feed(time.Now()))
	})
	mux.HandleFunc("GET /v1/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=5")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.stats())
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
		b, err := json.Marshal(s.Store.Stats(time.Now()))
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
