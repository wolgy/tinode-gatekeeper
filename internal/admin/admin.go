// Package admin exposes a small HTTP API for managing invite codes (generate,
// list, revoke) plus a tinode-account login that mints an httpOnly session
// cookie. Code endpoints accept either that cookie or the legacy static Bearer
// token (so the gk-invite CLI keeps working).
package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/wolgy/tinode-gatekeeper/internal/session"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodeauth"
)

// Unambiguous alphabet for generated codes (no 0/O/1/I/L).
const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

const cookieName = "gk_session"

// Config wires the admin server's dependencies.
type Config struct {
	Store       store.Store
	Token       string // legacy static Bearer (gk-invite); also the HMAC key
	Auth        tinodeauth.Authenticator
	Sessions    *session.Manager
	AdminLogins []string // logins allowed to manage codes
	CookiePath  string   // cookie Path (matches the Caddy /admin mount)
}

// Server is the admin HTTP API.
type Server struct {
	store      store.Store
	token      string
	auth       tinodeauth.Authenticator
	sessions   *session.Manager
	admins     map[string]bool
	cookiePath string
	limiter    *limiter
}

// New builds the admin server.
func New(cfg Config) *Server {
	admins := make(map[string]bool, len(cfg.AdminLogins))
	for _, a := range cfg.AdminLogins {
		a = strings.ToLower(strings.TrimSpace(a))
		if a != "" {
			admins[a] = true
		}
	}
	path := cfg.CookiePath
	if path == "" {
		path = "/admin"
	}
	return &Server{
		store:      cfg.Store,
		token:      cfg.Token,
		auth:       cfg.Auth,
		sessions:   cfg.Sessions,
		admins:     admins,
		cookiePath: path,
		limiter:    newLimiter(5, time.Minute),
	}
}

// Handler returns the HTTP router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Auth/session endpoints (not behind the code-auth middleware).
	mux.HandleFunc("POST /api/session", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.me)
	// Code management (cookie OR static Bearer).
	mux.HandleFunc("POST /api/codes", s.authAny(s.create))
	mux.HandleFunc("GET /api/codes", s.authAny(s.list))
	mux.HandleFunc("DELETE /api/codes/{code}", s.authAny(s.revoke))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

// ---- auth helpers ----

// clientIP returns the throttle key for the request. The admin API listens only
// on loopback (Caddy is the sole caller), so when the peer is loopback we trust
// the leftmost X-Forwarded-For entry Caddy sets — otherwise every proxied request
// shares one key and the login throttle becomes a self-DoS. Direct (non-proxied)
// requests can't reach us to spoof XFF.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "127.0.0.1" || host == "::1" {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if i := strings.IndexByte(xff, ','); i != -1 {
				return strings.TrimSpace(xff[:i])
			}
			return strings.TrimSpace(xff)
		}
	}
	return host
}

func (s *Server) sessionLogin(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", false
	}
	login, err := s.sessions.Verify(c.Value)
	if err != nil {
		return "", false
	}
	return login, true
}

func (s *Server) bearerOK(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return s.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) authAny(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.bearerOK(r) {
			next(w, r)
			return
		}
		if _, ok := s.sessionLogin(r); ok {
			next(w, r)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

// ---- session endpoints ----

type loginReq struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return
	}
	ip := clientIP(r)
	if s.limiter.blocked(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.User == "" || req.Pass == "" {
		writeErr(w, http.StatusBadRequest, "missing user or pass")
		return
	}
	login, err := s.auth.Validate(r.Context(), req.User, req.Pass)
	if errors.Is(err, tinodeauth.ErrInvalidCredentials) {
		s.limiter.fail(ip)
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误,或无管理员权限")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "无法连接聊天服务器,请稍后再试")
		return
	}
	if !s.admins[strings.ToLower(login)] {
		s.limiter.fail(ip)
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误,或无管理员权限")
		return
	}
	s.limiter.reset(ip)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    s.sessions.Issue(login),
		Path:     s.cookiePath,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.sessions.TTL().Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"login": login})
}

func (s *Server) logout(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: s.cookiePath, MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusOK)
}

// me reports the current web-session identity. It only honors the session cookie
// (not the static Bearer, which is for the gk-invite CLI, not the browser panel).
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	login, ok := s.sessionLogin(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "no session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": login})
}

// ---- code endpoints (unchanged behavior) ----

type createReq struct {
	Code       string `json:"code"`
	MaxUses    *int   `json:"max_uses"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Note       string `json:"note"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req createReq
	// An empty body means "all defaults" (gk-invite sends `{}`); a non-empty but
	// malformed body is a client error, not a silent random-code generation.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	maxUses := 1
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
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	saved, err := s.store.Get(c.Code)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request) {
	codes, err := s.store.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if codes == nil {
		codes = []*store.Code{}
	}
	writeJSON(w, http.StatusOK, codes)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	switch err := s.store.Revoke(r.PathValue("code")); err {
	case nil:
		w.WriteHeader(http.StatusNoContent)
	case store.ErrNotFound:
		writeErr(w, http.StatusNotFound, "not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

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
