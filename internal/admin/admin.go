// Package admin exposes a small HTTP API for managing invite codes (generate,
// list, revoke) plus a tinode-account login that mints an httpOnly session
// cookie. Code endpoints accept either that cookie or the legacy static Bearer
// token (so the gk-invite CLI keeps working).
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/wolgy/tinode-gatekeeper/internal/session"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodeauth"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodedb"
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
	AdminLogins []string              // logins allowed to manage codes
	CookiePath  string                // cookie Path (matches the Caddy /admin mount)
	Accounts    tinodedb.AccountStore // optional; nil disables account management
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
	accounts   tinodedb.AccountStore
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
		accounts:   cfg.Accounts,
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
	mux.HandleFunc("GET /api/accounts", s.authAny(s.listAccounts))
	mux.HandleFunc("POST /api/accounts/{id}/state", s.authAny(s.setAccountState))
	mux.HandleFunc("POST /api/accounts/{id}/displayname", s.authAny(s.setAccountName))
	mux.HandleFunc("POST /api/accounts/{id}/password", s.authAny(s.setAccountPassword))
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

// ---- account management ----

func stateLabel(s int16) string {
	switch s {
	case 0:
		return "正常"
	case 10:
		return "已停用"
	case 20:
		return "已删除"
	default:
		return "未知"
	}
}

type accountRow struct {
	ID         string `json:"id"`
	Login      string `json:"login"`
	Fn         string `json:"fn"`
	State      int16  `json:"state"`
	StateLabel string `json:"state_label"`
	Code       string `json:"code"`
	Created    int64  `json:"created"`
	LastSeen   int64  `json:"last_seen"`
}

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeErr(w, http.StatusNotImplemented, "account management not enabled")
		return
	}
	accts, err := s.accounts.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "tinode db error")
		return
	}
	codes, err := s.store.RedemptionMap()
	if err != nil {
		codes = map[string]string{}
	}
	out := make([]accountRow, 0, len(accts))
	for _, a := range accts {
		out = append(out, accountRow{
			ID: a.ID, Login: a.Login, Fn: a.Fn, State: a.State,
			StateLabel: stateLabel(a.State), Code: codes[a.Login],
			Created: a.Created, LastSeen: a.LastSeen,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// loginForID resolves a numeric id to its login (for the admin-protection rule).
func (s *Server) loginForID(ctx context.Context, id string) (string, bool, error) {
	accts, err := s.accounts.List(ctx)
	if err != nil {
		return "", false, err
	}
	for _, a := range accts {
		if a.ID == id {
			return a.Login, true, nil
		}
	}
	return "", false, nil
}

func (s *Server) setAccountState(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeErr(w, http.StatusNotImplemented, "account management not enabled")
		return
	}
	id := r.PathValue("id")
	var req struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var st int16
	switch req.State {
	case "ok":
		st = 0
	case "suspended":
		st = 10
	case "deleted":
		st = 20
	default:
		writeErr(w, http.StatusBadRequest, "invalid state (ok|suspended|deleted)")
		return
	}
	if st != 0 {
		login, found, err := s.loginForID(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "tinode db error")
			return
		}
		if !found {
			writeErr(w, http.StatusNotFound, "account not found")
			return
		}
		if s.admins[strings.ToLower(login)] {
			writeErr(w, http.StatusConflict, "管理员账号不可停用/删除")
			return
		}
	}
	found, err := s.accounts.SetState(r.Context(), id, st)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "tinode db error")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) setAccountName(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeErr(w, http.StatusNotImplemented, "account management not enabled")
		return
	}
	var req struct {
		Fn string `json:"fn"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Fn = strings.TrimSpace(req.Fn)
	if n := len([]rune(req.Fn)); n < 1 || n > 60 {
		writeErr(w, http.StatusBadRequest, "显示名需 1–60 字")
		return
	}
	found, err := s.accounts.SetDisplayName(r.Context(), r.PathValue("id"), req.Fn)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "tinode db error")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) setAccountPassword(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeErr(w, http.StatusNotImplemented, "account management not enabled")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len([]rune(req.Password)) < 6 {
		writeErr(w, http.StatusBadRequest, "密码至少 6 位")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}
	found, err := s.accounts.SetPassword(r.Context(), r.PathValue("id"), string(hash))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "tinode db error")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
