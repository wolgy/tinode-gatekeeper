package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wolgy/tinode-gatekeeper/internal/session"
	"github.com/wolgy/tinode-gatekeeper/internal/store"
	"github.com/wolgy/tinode-gatekeeper/internal/tinodedb"
)

type fakeAccounts struct {
	list    []tinodedb.Account
	state   map[string]int16
	names   map[string]string
	passwds map[string]string
}

func (f *fakeAccounts) List(_ context.Context) ([]tinodedb.Account, error) { return f.list, nil }
func (f *fakeAccounts) SetState(_ context.Context, id string, s int16) (bool, error) {
	for _, a := range f.list {
		if a.ID == id {
			if f.state == nil {
				f.state = map[string]int16{}
			}
			f.state[id] = s
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeAccounts) SetDisplayName(_ context.Context, id, fn string) (bool, error) {
	for _, a := range f.list {
		if a.ID == id {
			if f.names == nil {
				f.names = map[string]string{}
			}
			f.names[id] = fn
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeAccounts) SetPassword(_ context.Context, id, h string) (bool, error) {
	for _, a := range f.list {
		if a.ID == id {
			if f.passwds == nil {
				f.passwds = map[string]string{}
			}
			f.passwds[id] = h
			return true, nil
		}
	}
	return false, nil
}

func acctServer(fa *fakeAccounts) *Server {
	st := store.NewMemory()
	_ = st.RecordRedemption("amy", "AAAA-BBBB")
	return New(Config{
		Store: st, Token: "tok", Auth: &fakeAuth{},
		Sessions: session.New("tok", time.Hour), AdminLogins: []string{"ken"},
		CookiePath: "/admin", Accounts: fa,
	})
}

func bearer(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer tok")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func sampleAccounts() *fakeAccounts {
	return &fakeAccounts{list: []tinodedb.Account{
		{ID: "100", Login: "ken", Fn: "Ken", State: 0, Created: 1, LastSeen: 2},
		{ID: "200", Login: "amy", Fn: "Amy", State: 0, Created: 3, LastSeen: 4},
	}}
}

func TestAccounts_List_JoinsCode(t *testing.T) {
	srv := acctServer(sampleAccounts())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("GET", "/api/accounts", ""))
	if rec.Code != 200 {
		t.Fatalf("want 200, got %d (%s)", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"id":"200"`) || !strings.Contains(body, `"code":"AAAA-BBBB"`) {
		t.Fatalf("missing string-id or joined code: %s", body)
	}
}

func TestAccounts_ListDisabledWhenNil(t *testing.T) {
	srv := New(Config{Store: store.NewMemory(), Token: "tok", Auth: &fakeAuth{},
		Sessions: session.New("tok", time.Hour), AdminLogins: []string{"ken"}, CookiePath: "/admin"})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("GET", "/api/accounts", ""))
	if rec.Code != 501 {
		t.Fatalf("want 501 when accounts disabled, got %d", rec.Code)
	}
}

func TestAccounts_SuspendNonAdmin_OK(t *testing.T) {
	fa := sampleAccounts()
	srv := acctServer(fa)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/state", `{"state":"suspended"}`))
	if rec.Code != 200 || fa.state["200"] != 10 {
		t.Fatalf("suspend amy: code=%d state=%d", rec.Code, fa.state["200"])
	}
}

func TestAccounts_SuspendAdmin_Blocked(t *testing.T) {
	srv := acctServer(sampleAccounts())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/100/state", `{"state":"suspended"}`))
	if rec.Code != 409 {
		t.Fatalf("suspending admin ken must be 409, got %d", rec.Code)
	}
}

func TestAccounts_State_BadValue_400_NotFound_404(t *testing.T) {
	srv := acctServer(sampleAccounts())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/state", `{"state":"nonsense"}`))
	if rec.Code != 400 {
		t.Fatalf("bad state want 400, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/999/state", `{"state":"suspended"}`))
	if rec.Code != 404 {
		t.Fatalf("missing id want 404, got %d", rec.Code)
	}
}

func TestAccounts_Password_HashesAndShortRejected(t *testing.T) {
	fa := sampleAccounts()
	srv := acctServer(fa)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/password", `{"password":"abc"}`))
	if rec.Code != 400 {
		t.Fatalf("short pw want 400, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/password", `{"password":"longenough"}`))
	if rec.Code != 200 {
		t.Fatalf("reset want 200, got %d", rec.Code)
	}
	if h := fa.passwds["200"]; !strings.HasPrefix(h, "$2") {
		t.Fatalf("stored secret is not a bcrypt hash: %q", h)
	}
}

func TestAccounts_Rename_OK(t *testing.T) {
	fa := sampleAccounts()
	srv := acctServer(fa)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/displayname", `{"fn":"Amy New"}`))
	if rec.Code != 200 || fa.names["200"] != "Amy New" {
		t.Fatalf("rename: code=%d name=%q", rec.Code, fa.names["200"])
	}
}

func TestAccounts_Rename_BoundaryRejected(t *testing.T) {
	srv := acctServer(sampleAccounts())
	for _, body := range []string{`{"fn":""}`, `{"fn":"   "}`, `{"fn":"` + strings.Repeat("x", 61) + `"}`} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/200/displayname", body))
		if rec.Code != 400 {
			t.Fatalf("fn %q want 400, got %d", body, rec.Code)
		}
	}
}

// Re-enabling an admin account (state=ok) must be allowed — the protection only
// blocks suspend/delete, otherwise a suspended admin could never be restored.
func TestAccounts_EnableAdmin_Allowed(t *testing.T) {
	fa := sampleAccounts()
	fa.list[0].State = 10 // ken currently suspended
	srv := acctServer(fa)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, bearer("POST", "/api/accounts/100/state", `{"state":"ok"}`))
	if rec.Code != 200 {
		t.Fatalf("re-enabling admin ken must be 200, got %d", rec.Code)
	}
}

// Every account endpoint must return 501 when account management is disabled.
func TestAccounts_AllEndpointsDisabledWhenNil(t *testing.T) {
	srv := New(Config{Store: store.NewMemory(), Token: "tok", Auth: &fakeAuth{},
		Sessions: session.New("tok", time.Hour), AdminLogins: []string{"ken"}, CookiePath: "/admin"})
	cases := []struct{ method, path, body string }{
		{"GET", "/api/accounts", ""},
		{"POST", "/api/accounts/200/state", `{"state":"suspended"}`},
		{"POST", "/api/accounts/200/displayname", `{"fn":"x"}`},
		{"POST", "/api/accounts/200/password", `{"password":"longenough"}`},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, bearer(c.method, c.path, c.body))
		if rec.Code != 501 {
			t.Fatalf("%s %s disabled want 501, got %d", c.method, c.path, rec.Code)
		}
	}
}
