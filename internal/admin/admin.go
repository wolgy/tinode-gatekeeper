// Package admin exposes a small Bearer-token-protected HTTP API for managing
// invite codes (real-time generation, listing, revocation).
package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/wolgy/tinode-gatekeeper/internal/store"
)

// Unambiguous alphabet for generated codes (no 0/O/1/I/L).
const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// Server is the admin HTTP API.
type Server struct {
	store store.Store
	token string
}

func New(st store.Store, token string) *Server { return &Server{store: st, token: token} }

// Handler returns the HTTP router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/codes", s.auth(s.create))
	mux.HandleFunc("GET /api/codes", s.auth(s.list))
	mux.HandleFunc("DELETE /api/codes/{code}", s.auth(s.revoke))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type createReq struct {
	Code       string `json:"code"`        // optional; generated if empty
	MaxUses    *int   `json:"max_uses"`    // nil → 1 (single-use); 0 → unlimited; N → N uses
	TTLSeconds int64  `json:"ttl_seconds"` // optional; 0 → never expires
	Note       string `json:"note"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req createReq
	_ = json.NewDecoder(r.Body).Decode(&req) // empty body is fine → all defaults

	maxUses := 1 // default: single-use
	if req.MaxUses != nil {
		maxUses = *req.MaxUses
	}
	c := &store.Code{Code: req.Code, MaxUses: maxUses, Note: req.Note}
	if c.Code == "" {
		c.Code = generateCode()
	}
	if req.TTLSeconds > 0 {
		c.ExpiresAt = time.Now().Unix() + req.TTLSeconds
	}
	if err := s.store.Add(c); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saved, err := s.store.Get(c.Code)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request) {
	codes, err := s.store.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if codes == nil {
		codes = []*store.Code{}
	}
	writeJSON(w, http.StatusOK, codes)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	err := s.store.Revoke(r.PathValue("code"))
	if err == store.ErrNotFound {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// generateCode returns a random, readable code like "AB7K-9QMR".
func generateCode() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var sb strings.Builder
	for i, x := range b {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(x)%len(alphabet)])
	}
	return sb.String()
}
