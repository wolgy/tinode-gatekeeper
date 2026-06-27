package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wolgy/tinode-gatekeeper/internal/session"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodeauth"
)

// fakeAuth: only ken/right is valid.
type fakeAuth struct{ down bool }

func (f *fakeAuth) Validate(_ context.Context, user, pass string) (string, error) {
	if f.down {
		return "", errors.New("backend down")
	}
	if user == "ken" && pass == "right" {
		return "ken", nil
	}
	return "", tinodeauth.ErrInvalidCredentials
}

func newTestServer(fa *fakeAuth) *Server {
	return New(Config{
		Store:       store.NewMemory(),
		Token:       "static-token",
		Auth:        fa,
		Sessions:    session.New("static-token", time.Hour),
		AdminLogins: []string{"ken"},
		CookiePath:  "/admin",
	})
}

func sessionCookie(t *testing.T, srv *Server) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"right"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("login: want 200, got %d (%s)", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatal("no session cookie set")
	return nil
}

func TestLogin_BadCreds_401(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

func TestLogin_NotAllowlisted_401(t *testing.T) {
	fa := &fakeAuth{}
	srv := New(Config{
		Store: store.NewMemory(), Token: "t", Auth: fa,
		Sessions: session.New("t", time.Hour), AdminLogins: []string{"someoneelse"}, CookiePath: "/admin",
	})
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"right"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("want 401 for non-allowlisted, got %d", rec.Code)
	}
}

func TestLogin_BackendDown_502(t *testing.T) {
	srv := newTestServer(&fakeAuth{down: true})
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"right"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 502 {
		t.Fatalf("want 502, got %d", rec.Code)
	}
}

func TestCodes_RejectsNoAuth(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	req := httptest.NewRequest("GET", "/api/codes", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("want 401 without auth, got %d", rec.Code)
	}
}

func TestCodes_AcceptsSessionCookie(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	cookie := sessionCookie(t, srv)
	req := httptest.NewRequest("GET", "/api/codes", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("want 200 with cookie, got %d", rec.Code)
	}
}

func TestCodes_AcceptsStaticBearer(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	req := httptest.NewRequest("GET", "/api/codes", nil)
	req.Header.Set("Authorization", "Bearer static-token")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("want 200 with bearer, got %d", rec.Code)
	}
}

func TestMe_NoSession_401_WithSession_200(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	if rec.Code != 401 {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	cookie := sessionCookie(t, srv)
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ken") {
		t.Fatalf("want 200 with ken, got %d (%s)", rec.Code, rec.Body)
	}
}

func TestLogin_WrongContentType_415(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader("user=ken&pass=right"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 415 {
		t.Fatalf("want 415 for non-json, got %d", rec.Code)
	}
}

func TestLogin_ThrottledAfterFailures_429(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	post := func() int {
		req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.7:5555" // stable key across attempts
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 5; i++ {
		if got := post(); got != 401 {
			t.Fatalf("attempt %d: want 401, got %d", i+1, got)
		}
	}
	if got := post(); got != 429 {
		t.Fatalf("6th attempt: want 429 (throttled), got %d", got)
	}
}

func TestLogout_ClearsCookie(t *testing.T) {
	srv := newTestServer(&fakeAuth{})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/logout", nil))
	if rec.Code != 200 {
		t.Fatalf("logout want 200, got %d", rec.Code)
	}
	var c *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == cookieName {
			c = ck
		}
	}
	if c == nil || c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("logout should clear cookie (empty value, MaxAge<0), got %+v", c)
	}
}

func TestCodes_RejectsExpiredSession(t *testing.T) {
	// A session manager with negative TTL issues already-expired tokens. Login
	// still succeeds (it doesn't verify the token it just minted), but using that
	// cookie on a protected endpoint must be rejected.
	srv := New(Config{
		Store: store.NewMemory(), Token: "static-token", Auth: &fakeAuth{},
		Sessions: session.New("static-token", -time.Hour), AdminLogins: []string{"ken"}, CookiePath: "/admin",
	})
	req := httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"user":"ken","pass":"right"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("login want 200, got %d", rec.Code)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie set")
	}
	req2 := httptest.NewRequest("GET", "/api/codes", nil)
	req2.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != 401 {
		t.Fatalf("expired session: want 401, got %d", rec2.Code)
	}
}
