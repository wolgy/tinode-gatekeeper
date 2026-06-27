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
