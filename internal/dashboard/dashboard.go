// Package dashboard serves Mamochi's local web page on 127.0.0.1 only. A
// random session token in the URL protects the action endpoint from other
// sites in the browser.
package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/hernalfelix/mamochi/internal/detect"
	"github.com/hernalfelix/mamochi/internal/guard"
)

//go:embed index.html
var page []byte

//go:embed mark.png
var mark []byte

// Server is the dashboard.
type Server struct {
	Guard *guard.Guard
	Token string
}

// New creates a dashboard with a fresh session token.
func New(g *guard.Guard) *Server {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Server{Guard: g, Token: hex.EncodeToString(b)}
}

func (s *Server) authorized(r *http.Request) bool {
	t := r.Header.Get("X-Mamochi-Token")
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.Token)) == 1
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("GET /mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "max-age=86400")
		_, _ = w.Write(mark)
	})
	mux.HandleFunc("GET /api/report", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		rep, _ := s.Guard.Dir.LoadReport()
		writeJSON(w, map[string]any{"report": rep, "mood": guard.MoodOf(rep), "collective": s.Guard.Intel.Known(), "hub": s.Guard.Config.HubURL != ""})
	})
	mux.HandleFunc("POST /api/scan", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		rep, err := s.Guard.Scan()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"report": rep, "mood": guard.MoodOf(rep)})
	})
	mux.HandleFunc("POST /api/act", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req struct {
			ID     string        `json:"id"`
			Action detect.Action `json:"action"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		msg, err := s.Guard.Act(req.ID, req.Action)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{"message": msg})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
