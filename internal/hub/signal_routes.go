package hub

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hernalfelix/mamochi/internal/collective"
)

func (s *Server) signalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/signal-key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		writeJSON(w, map[string]string{"key": base64.StdEncoding.EncodeToString(s.Signals.PublicKey()), "alg": "X25519-HKDF-SHA256-AES256GCM"})
	})
	mux.HandleFunc("POST /v1/signals", func(w http.ResponseWriter, r *http.Request) {
		var b collective.SealedBatch
		dev, ok := s.open(w, r, &b)
		if !ok {
			return
		}
		known := func(sha string) (string, bool) {
			res := s.Lookup(sha)
			if !res.Bad || len(res.Matches) == 0 {
				return "", false
			}
			return res.Matches[0].Source + ": " + res.Matches[0].Detail, true
		}
		rep, err := s.Signals.Add(dev, b, time.Now(), known)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, rep)
	})
	mux.HandleFunc("GET /v1/brain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=30")
		writeJSON(w, s.Signals.Stats())
	})

	// Admin routes for the brain. Bearer token from signals/admin.token.
	admin := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.Signals.Authorized(r.Header.Get("Authorization")) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			h(w, r)
		}
	}
	mux.HandleFunc("GET /v1/admin/signals", admin(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 200
		}
		status := r.URL.Query().Get("status")
		if status == "" {
			status = "pending"
		}
		writeJSON(w, s.Signals.List(status, limit))
	}))
	mux.HandleFunc("GET /v1/admin/investigations", admin(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, s.Signals.PendingInvestigations(time.Now()))
	}))
	mux.HandleFunc("POST /v1/admin/investigations/{id}", admin(func(w http.ResponseWriter, r *http.Request) {
		var res InvestigationResult
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&res); err != nil || strings.TrimSpace(res.Summary) == "" {
			http.Error(w, "bad result", http.StatusBadRequest)
			return
		}
		switch res.Risk {
		case "low", "medium", "high", "":
		default:
			res.Risk = ""
		}
		inv, ok := s.Signals.FinishInvestigation(r.PathValue("id"))
		if !ok {
			http.Error(w, "unknown or finished investigation", http.StatusNotFound)
			return
		}
		if s.Bot != nil {
			go s.Bot.deliverInvestigation(inv, res)
		}
		writeJSON(w, map[string]bool{"delivered": s.Bot != nil})
	}))
	mux.HandleFunc("POST /v1/admin/verdicts", admin(func(w http.ResponseWriter, r *http.Request) {
		var in []VerdictInput
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		n, err := s.Signals.SetVerdicts(in, time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]int{"stored": n})
	}))
}
