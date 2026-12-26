package server

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
)

// memStore is an in-memory Store for handler tests. The real one is tested against
// Postgres in internal/store.
type memStore struct {
	mu       sync.Mutex
	users    map[string]store.User // by subject
	sessions map[string]string     // token -> subject
	states   map[string]store.LoginState
	n        int
	down     bool
}

func newMem() *memStore {
	return &memStore{users: map[string]store.User{}, sessions: map[string]string{}, states: map[string]store.LoginState{}}
}

func (m *memStore) Ping(context.Context) error {
	if m.down {
		return errors.New("down")
	}
	return nil
}

func (m *memStore) UpsertUser(_ context.Context, id store.Identity) (store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id.Subject]; ok {
		return u, nil
	}
	role := "viewer"
	if len(m.users) == 0 {
		role = store.Admin
	}
	m.n++
	u := store.User{ID: id.Subject, TenantID: "t1", TenantName: id.TenantName, Email: id.Email, DisplayName: id.Name, Role: role, IdP: id.IdP, IdPTenantID: id.IdPTenantID}
	m.users[id.Subject] = u
	return u, nil
}

func (m *memStore) CreateSession(_ context.Context, u store.User) (string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	tok := "tok" + strings.Repeat("x", m.n)
	m.sessions[tok] = u.ID
	return tok, time.Now().Add(time.Hour), nil
}

func (m *memStore) UserBySession(ctx context.Context, tok string) (store.User, error) {
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > 10*time.Second {
		return store.User{}, errors.New("the lookup needs a time limit")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return store.User{}, errors.New("down")
	}
	sub, ok := m.sessions[tok]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return m.users[sub], nil
}

func (m *memStore) RevokeSession(_ context.Context, tok string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return errors.New("down")
	}
	delete(m.sessions, tok)
	return nil
}

func (m *memStore) SignIns(context.Context, store.User, string) ([]store.SignIn, error) {
	return nil, errors.New("not here")
}

func (m *memStore) EndSignIns(context.Context, store.User, string) (int64, error) {
	return 0, errors.New("not here")
}

func (m *memStore) SaveLoginState(_ context.Context, ls store.LoginState) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	st := "state" + strings.Repeat("y", m.n)
	m.states[st] = ls
	return st, nil
}

func (m *memStore) TakeLoginState(_ context.Context, st string) (store.LoginState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return store.LoginState{}, errors.New("down")
	}
	ls, ok := m.states[st]
	if !ok {
		return store.LoginState{}, store.ErrNotFound
	}
	delete(m.states, st)
	return ls, nil
}

// refusingGoogle stands in for Google and always gives the same reason.
type refusingGoogle struct{ why error }

func (refusingGoogle) ID() string    { return "google" }
func (refusingGoogle) Label() string { return "Sign in with Google" }
func (refusingGoogle) AuthURL(state, _, _ string) string {
	return auth.GoogleIssuer + "/?state=" + state
}
func (g refusingGoogle) Exchange(context.Context, string, string, string) (store.Identity, error) {
	return store.Identity{}, g.why
}

// refusingProvider stands in for Microsoft and refuses every directory.
type refusingProvider struct{}

func (refusingProvider) ID() string    { return "microsoft" }
func (refusingProvider) Label() string { return "Sign in with Microsoft" }
func (refusingProvider) AuthURL(state, _, _ string) string {
	return "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?state=" + state
}
func (refusingProvider) Exchange(context.Context, string, string, string) (store.Identity, error) {
	return store.Identity{}, auth.ErrTenantNotAllowed
}

func newTestServer(t *testing.T, providers ...auth.Provider) (*httptest.Server, *memStore) {
	t.Helper()
	u, _ := url.Parse("http://localhost:8080")
	cfg := config.Config{Stage: config.StageLocal, PublicURL: u, DevSignIn: true}
	st := newMem()
	srv, err := New(cfg, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", providers...)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

func client(t *testing.T, follow bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

func body(t *testing.T, r *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	return string(b)
}

func TestHealthAndHeaders(t *testing.T) {
	ts, st := newTestServer(t, &auth.Dev{})
	r, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if got := body(t, r); r.StatusCode != 200 || got != "ok\n" {
		t.Fatalf("healthz = %d %q, and everybody can read it", r.StatusCode, got)
	}
	csp := r.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Errorf("CSP must not allow unsafe sources: %s", csp)
	}
	if r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff missing")
	}

	// Everybody can ask this, a monitoring tool too. So it says only whether Besfort is ready.
	wantHeaders := []string{"Content-Length", "Content-Security-Policy", "Content-Type", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
		"Date", "Permissions-Policy", "Referrer-Policy", "X-Content-Type-Options"}
	for _, x := range []struct {
		down bool
		code int
		text string
	}{{false, 200, "ready\n"}, {true, 503, "database not reachable\n"}} {
		st.down = x.down
		r, err := http.Get(ts.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		if got := body(t, r); r.StatusCode != x.code || got != x.text {
			t.Errorf("readyz, database down %v: %d %q", x.down, r.StatusCode, got)
		}
		// The headers are those of every page. A new one has to be looked at first.
		names := slices.Sorted(maps.Keys(r.Header))
		if head := fmt.Sprint(r.Header); strings.Contains(head, "test") || !slices.Equal(names, wantHeaders) {
			t.Errorf("readyz says more than that: %s", head)
		}
		h, err := http.Head(ts.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		if _ = h.Body.Close(); h.StatusCode != x.code {
			t.Errorf("readyz for a tool that asks with HEAD, database down %v: %d", x.down, h.StatusCode)
		}
	}
}

func TestHomeNeedsSignIn(t *testing.T) {
	ts, _ := newTestServer(t, &auth.Dev{})
	r, err := client(t, false).Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/signin" {
		t.Fatalf("got %d to %q", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = http.Get(ts.URL + "/nope")
	if r.StatusCode != 404 {
		t.Fatalf("unknown page = %d", r.StatusCode)
	}
}

// With the database away nobody can say who is signed in. That is an error, and not a reason to
// send people to the sign-in page. Who has no session, or one that has ended, does go there.
func TestSessionLookup(t *testing.T) {
	ts, st := newTestServer(t, &auth.Dev{})
	for _, c := range []struct {
		cookie string
		down   bool
		away   bool // the answer is the error page
	}{
		{"besfort_session=ended", false, false},
		{"besfort_session=ended", true, true},
		{"", false, false},
		{"", true, false}, // without a cookie the database is not asked
	} {
		st.down = c.down
		for _, path := range []string{"/", "/audit", "/audit/1", "/audit/1/chain", "/signin"} {
			req, _ := http.NewRequest("GET", ts.URL+path, nil)
			req.Header.Set("Cookie", c.cookie)
			r, err := client(t, false).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			page, code, to := body(t, r), http.StatusSeeOther, "/signin"
			if path != "/" {
				to += "?" + url.Values{"next": {path}}.Encode()
			}
			if c.away {
				code, to = http.StatusServiceUnavailable, ""
			} else if path == "/signin" {
				code, to = http.StatusOK, ""
			}
			if r.StatusCode != code || r.Header.Get("Location") != to || strings.Contains(page, "Not available right now") != c.away {
				t.Errorf("%+v: %s = %d to %q, want %d to %q", c, path, r.StatusCode, r.Header.Get("Location"), code, to)
			}
		}
	}
}

// Besfort reads the list of organizations when it starts. Who is signed in from one that is no
// longer on it goes to the sign-in with the next click.
func TestSessionOfAnOrganizationThatIsNoLongerAllowed(t *testing.T) {
	p := newPortal(t)
	cookies := map[string]*http.Cookie{}
	for _, directory := range []string{"stays", "goes"} {
		u, err := p.st.UpsertUser(t.Context(), store.Identity{IdP: "entra", IdPTenantID: directory, Subject: "a", Name: "Pat", TenantName: directory, Guest: store.GuestNo})
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := p.st.CreateSession(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		cookies[directory] = &http.Cookie{Name: "besfort_session", Value: token}
	}
	for _, allowed := range [][]string{{"stays", "goes"}, {"stays"}} {
		cfg := p.srv.cfg
		cfg.EntraClientID, cfg.AllowedTenantIDs = "e", allowed
		srv, err := New(cfg, p.st, p.trail, p.srv.log, "test")
		if err != nil {
			t.Fatal(err)
		}
		for directory, cookie := range cookies {
			for _, path := range []string{"/", "/audit"} {
				r := httptest.NewRequest("GET", path, nil)
				r.AddCookie(cookie)
				w := httptest.NewRecorder()
				srv.Handler().ServeHTTP(w, r)
				atSignIn := w.Code == http.StatusSeeOther && strings.HasPrefix(w.Header().Get("Location"), "/signin")
				if atSignIn == slices.Contains(allowed, directory) {
					t.Errorf("allowed %q, %s from %q: %d to %q", allowed, path, directory, w.Code, w.Header().Get("Location"))
				}
			}
		}
	}
}

func TestSignInLeadsBackToTheOpenedPage(t *testing.T) {
	const opened = "/audit?device=fw+1&q=%C3%BC%26x"
	ts, st := newTestServer(t, &auth.Dev{})
	c := client(t, true)
	r, err := c.Get(ts.URL + opened)
	if err != nil {
		t.Fatal(err)
	}
	if r.Request.URL.Path != "/signin" || r.Request.URL.Query().Get("next") != opened {
		t.Fatalf("sent to %s", r.Request.URL)
	}
	next := html.UnescapeString(between(body(t, r), `name="next" value="`, `"`))
	if r, err = c.PostForm(ts.URL+"/signin/dev", url.Values{"next": {next}}); err != nil {
		t.Fatal(err)
	}
	form := body(t, r)
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.Path, "/auth/") {
			return nil
		}
		return http.ErrUseLastResponse
	}
	r, err = c.PostForm(ts.URL+"/dev/signin", url.Values{"state": {between(form, `name="state" value="`, `"`)}, "nonce": {between(form, `name="nonce" value="`, `"`)}, "email": {"a@example.com"}, "name": {"A"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Location"); got != opened {
		t.Errorf("after signing in: %q, want %q", got, opened)
	}
	// The form and the start of the sign-in both refuse another server.
	c = client(t, true)
	if r, err = c.Get(ts.URL + "/signin?next=//evil.example"); err != nil {
		t.Fatal(err)
	}
	if page := body(t, r); !strings.Contains(page, `name="next" value="/"`) || strings.Contains(page, "evil") {
		t.Error("the form carries another server")
	}
	if _, err = c.PostForm(ts.URL+"/signin/dev", url.Values{"next": {"//evil.example"}}); err != nil {
		t.Fatal(err)
	}
	for _, ls := range st.states {
		if ls.Next != "/" {
			t.Errorf("the sign-in keeps %q", ls.Next)
		}
	}
}

// The way back survives a refused sign-in, and is checked again when it comes out of the store.
func TestSignInKeepsThePageAfterARefusal(t *testing.T) {
	ts, st := newTestServer(t, refusingProvider{}, &auth.Dev{})
	callback := func(provider, code, next string) (*http.Response, string) {
		state, _ := st.SaveLoginState(context.Background(), store.LoginState{Provider: provider, Nonce: "n", Next: next})
		req, _ := http.NewRequest("GET", ts.URL+"/auth/callback/"+provider+"?"+url.Values{"state": {state}, "code": {code}}.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: "besfort_signin", Value: state})
		r, err := client(t, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	for next, want := range map[string]string{"/audit?q=x": "/audit?q=x", "//evil.example": "/", "": "/"} {
		if r, page := callback("microsoft", "c", next); r.StatusCode != http.StatusForbidden || !strings.Contains(page, `name="next" value="`+want+`"`) {
			t.Errorf("%q after a refusal = %d with next %q, want %q", next, r.StatusCode, between(page, `name="next" value="`, `"`), want)
		}
		if r, _ := callback("dev", auth.DevCode("a@example.com", "A", "n"), next); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != want {
			t.Errorf("%q after signing in = %d to %q, want %q", next, r.StatusCode, r.Header.Get("Location"), want)
		}
	}
}

func TestSignInNeverLeadsToAnotherServer(t *testing.T) {
	for _, next := range []string{
		"", "audit", "https://evil.example", "https:/evil.example", "https:evil.example", "HTTPS://evil.example/audit", "javascript:alert(1)", "data:text/html,x",
		"//evil.example", "///evil.example", "////evil.example", "/\\evil.example", "\\\\evil.example", "\\/evil.example", "/\\/evil.example", "/audit\\..\\..\\evil",
		"/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "\t//evil.example", " //evil.example", " /audit", "/\x00/evil.example", "/\x7f/evil.example",
		"@evil.example", "user@evil.example/", "?x", "#x", "/%", "/" + strings.Repeat("x", 4000),
		"/signin", "/signin?next=/audit", "/signin/dev", "/signout", "/auth/callback/dev?error=x", "/dev/signin", "/./signin", "/audit/../signin", "/%73ignin",
	} {
		if got := ownPage(next); got != "/" {
			t.Errorf("%.40q leads to %.60q", next, got)
		}
	}
	for _, next := range []string{"/", "/audit", "/audit/12", "/audit/12/chain", "/audit?q=//x&day=2026-12-22", "/audit?q=https://x", "/audit?q=%5C%09", "/audit#call-3", "/%2F/evil.example", "/x@evil.example"} {
		if got := ownPage(next); got != next {
			t.Errorf("%q became %q", next, got)
		}
	}
	// What the redirect sends stays on this server for everything that is let through.
	for _, next := range []string{"/.//evil.example", "/x/..//evil.example", "/%2F/evil.example", "/%09/evil.example", "/%5Cevil.example", "/;//evil.example"} {
		w := httptest.NewRecorder()
		http.Redirect(w, httptest.NewRequest("GET", "/auth/callback/dev", nil), ownPage(next), http.StatusSeeOther)
		if to := w.Header().Get("Location"); !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") || strings.Contains(to, "\\") {
			t.Errorf("%q leads to %q", next, to)
		}
	}
}

// Who cannot be signed out must know it, and must be able to try again.
func TestSignOutWithoutDatabaseSaysSo(t *testing.T) {
	ts, st := newTestServer(t, &auth.Dev{})
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	for _, down := range []bool{true, false} {
		st.down = down
		req, _ := http.NewRequest("POST", ts.URL+"/signout", nil)
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		r, err := client(t, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page, cookie := body(t, r), r.Header.Get("Set-Cookie")
		if down && (r.StatusCode != http.StatusServiceUnavailable || !strings.Contains(page, "You are still signed in") || cookie != "" || len(st.sessions) != 1) {
			t.Errorf("without the database: %d, cookie %q, %d sessions: %s", r.StatusCode, cookie, len(st.sessions), page)
		}
		if !down && (r.StatusCode != http.StatusSeeOther || !strings.Contains(cookie, "besfort_session=;") || len(st.sessions) != 0) {
			t.Errorf("with the database: %d, cookie %q, %d sessions", r.StatusCode, cookie, len(st.sessions))
		}
	}
}

func TestCallbackTellsAnExpiredSignInFromAMissingDatabase(t *testing.T) {
	st := newMem()
	local, _ := url.Parse("http://localhost:8080")
	for _, c := range []struct {
		down bool
		code int
		text string
	}{{false, http.StatusBadRequest, "has expired"}, {true, http.StatusServiceUnavailable, "not available right now"}} {
		st.down = c.down
		var out strings.Builder
		srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, nil, slog.New(slog.NewTextHandler(&out, nil)), "test", &auth.Dev{})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/auth/callback/dev?state=unknown&code=c", nil)
		req.AddCookie(&http.Cookie{Name: "besfort_signin", Value: "unknown"})
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.text) {
			t.Errorf("down = %v: %d %s", c.down, w.Code, w.Body)
		}
		// The reason goes to the log, without the state from the address.
		if log := out.String(); strings.Contains(log, "level=ERROR") != c.down || strings.Contains(log, "err=down") != c.down || strings.Contains(log, "unknown") {
			t.Errorf("down = %v, log: %s", c.down, log)
		}
	}
}

// silentDB never answers, like a database behind a firewall that drops everything. It still
// knows who is signed in, so that the calls after that are reached.
type silentDB struct {
	failingTrail
	*memStore
	asked map[string]bool
}

func (s silentDB) wait(ctx context.Context, what string) error {
	s.asked[what] = true
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return errors.New("nothing ended the wait")
	}
}

func (s silentDB) UpsertUser(ctx context.Context, _ store.Identity) (store.User, error) {
	return store.User{}, s.wait(ctx, "UpsertUser")
}
func (s silentDB) RevokeSession(ctx context.Context, _ string) error {
	return s.wait(ctx, "RevokeSession")
}
func (s silentDB) SignIns(ctx context.Context, _ store.User, _ string) ([]store.SignIn, error) {
	return nil, s.wait(ctx, "SignIns")
}
func (s silentDB) EndSignIns(ctx context.Context, _ store.User, _ string) (int64, error) {
	return 0, s.wait(ctx, "EndSignIns")
}
func (s silentDB) SaveLoginState(ctx context.Context, _ store.LoginState) (string, error) {
	return "", s.wait(ctx, "SaveLoginState")
}
func (s silentDB) TakeLoginState(ctx context.Context, state string) (store.LoginState, error) {
	if state == "silent" {
		return store.LoginState{}, s.wait(ctx, "TakeLoginState")
	}
	return s.memStore.TakeLoginState(ctx, state)
}
func (s silentDB) List(ctx context.Context, _ string, _ audit.Filter) ([]audit.Record, bool, error) {
	return nil, false, s.wait(ctx, "List")
}
func (s silentDB) Get(ctx context.Context, _ string, seq int64) (audit.Record, error) {
	if seq == 2 { // so that the check of the chain is reached
		return audit.Record{}, nil
	}
	return audit.Record{}, s.wait(ctx, "Get")
}
func (s silentDB) VerifyPart(ctx context.Context, _ string, _ *audit.Check) error {
	return s.wait(ctx, "Verify")
}

func TestPagesDoNotWaitForeverForTheDatabase(t *testing.T) {
	db := silentDB{memStore: newMem(), asked: map[string]bool{}}
	u, _ := db.memStore.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := db.CreateSession(context.Background(), u)
	state, _ := db.memStore.SaveLoginState(context.Background(), store.LoginState{Provider: "dev", Nonce: "n"})
	local, _ := url.Parse("http://localhost:8080")
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, db, db, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", &auth.Dev{})
	if err != nil {
		t.Fatal(err)
	}
	if longest := max(srv.pageLimit, srv.chainLimit*5/4); longest > 25*time.Second {
		t.Errorf("a page waits up to %s, and the server stops writing after 30 s", longest)
	}
	srv.pageLimit, srv.chainLimit = 40*time.Millisecond, 40*time.Millisecond
	callback := func(state string) string {
		return "/auth/callback/dev?" + url.Values{"state": {state}, "code": {auth.DevCode("a@example.com", "A", "n")}}.Encode()
	}
	for _, c := range []struct{ method, path, state, asks, text string }{
		{"GET", "/audit", "", "List", "The audit trail could not be read"},
		{"GET", "/audit/1", "", "Get", "The audit trail could not be read"},
		{"GET", "/audit/1/chain", "", "Get", "The audit trail could not be read"},
		{"GET", "/audit/2/chain", "", "Verify", "could not be checked right now"},
		{"POST", "/signin/dev", "", "SaveLoginState", "Sign-in is not available right now"},
		{"GET", callback("silent"), "silent", "TakeLoginState", "Sign-in is not available right now"},
		{"GET", callback(state), state, "UpsertUser", "Sign-in is not available right now"},
		{"GET", "/sign-ins", "", "SignIns", "cannot read your sign-ins"},
		{"POST", "/sign-ins/end", "", "EndSignIns", "Your other sign-ins are still there"},
		{"POST", "/signout", "", "RevokeSession", "You are still signed in"},
	} {
		req := httptest.NewRequest(c.method, c.path, nil)
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		req.AddCookie(&http.Cookie{Name: "besfort_signin", Value: c.state})
		w := httptest.NewRecorder()
		start := time.Now()
		srv.Handler().ServeHTTP(w, req)
		page := w.Body.String()
		code := http.StatusServiceUnavailable
		if c.asks == "Verify" {
			code = http.StatusOK // the record is there, only the check of the chain is not
		}
		if took := time.Since(start); w.Code != code || !db.asked[c.asks] || took > 2*time.Second ||
			!strings.Contains(page, c.text) || !strings.Contains(page, "</html>") {
			t.Errorf("%s %s = %d after %s (%s asked: %v): %s", c.method, c.path, w.Code, took, c.asks, db.asked[c.asks], page)
		}
	}
}

// silentTenants is the database of the AI clients when it stays silent.
type silentTenants struct{}

func (silentTenants) InTenant(ctx context.Context, _ string, _ func(pgx.Tx) error) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestAIClientsDoNotWaitForeverForTheDatabase(t *testing.T) {
	local, _ := url.Parse("http://localhost:8080")
	log := slog.New(slog.DiscardHandler)
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, newMem(), nil, log, "test", &auth.Dev{})
	if err != nil {
		t.Fatal(err)
	}
	clients, err := oauth.New(t.Context(), local, silentTenants{}, log, func(string, string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithAIAccess(gateway.New(nil, nil, nil, log, "test")).ConnectClients(clients)
	srv.pageLimit = 40 * time.Millisecond
	token := "besfort_refresh_5b0c4a52-3a0e-4b3e-9a55-0f5c5d1f7a10_" + strings.Repeat("A", 52)
	for _, path := range []string{oauth.TokenPath, oauth.RevokePath} {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "token": {token}, "client_id": {"https://client.example/id"}}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // only for a test that hangs
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		start := time.Now()
		srv.Handler().ServeHTTP(w, r)
		cancel()
		if took := time.Since(start); w.Code != http.StatusServiceUnavailable || took > 2*time.Second {
			t.Errorf("%s = %d after %s: %s", path, w.Code, took, w.Body)
		}
	}
}

// The whole sign-in round trip with the local dev provider: start, provider form,
// callback, session, home page, sign-out.
func TestDevSignInRoundTrip(t *testing.T) {
	ts, st := newTestServer(t, &auth.Dev{})
	c := client(t, true)

	r, err := c.Get(ts.URL + "/signin")
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, r)
	if !strings.Contains(page, `action="/signin/dev"`) {
		t.Fatal("sign-in page lacks the dev button")
	}
	// Start: the redirect lands on the dev form, which carries state and nonce.
	r, err = c.Post(ts.URL+"/signin/dev", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	form := body(t, r)
	state := between(form, `name="state" value="`, `"`)
	nonce := between(form, `name="nonce" value="`, `"`)
	if state == "" || nonce == "" {
		t.Fatalf("dev form lacks state or nonce: %s", form)
	}
	r, err = c.PostForm(ts.URL+"/dev/signin", url.Values{"state": {state}, "nonce": {nonce}, "email": {"pat@example.com"}, "name": {"Pat Example"}})
	if err != nil {
		t.Fatal(err)
	}
	home := body(t, r)
	if r.Request.URL.Path != "/" || !strings.Contains(home, "Welcome, Pat Example") || !strings.Contains(home, "Admin") {
		t.Fatalf("expected the home page as admin, got %s: %.300s", r.Request.URL, home)
	}
	if len(st.sessions) != 1 {
		t.Fatal("one session expected")
	}
	// The same state cannot be used twice.
	r, _ = c.Get(ts.URL + "/auth/callback/dev?" + url.Values{"state": {state}, "code": {auth.DevCode("x@y.z", "X", nonce)}}.Encode())
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback = %d", r.StatusCode)
	}
	// Sign out ends the session.
	r, err = c.Post(ts.URL+"/signout", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Request.URL.Path != "/signin" || len(st.sessions) != 0 {
		t.Fatalf("sign-out: at %s with %d sessions", r.Request.URL.Path, len(st.sessions))
	}
}

func TestCallbackNeedsSameBrowser(t *testing.T) {
	ts, st := newTestServer(t, &auth.Dev{})
	state, _ := st.SaveLoginState(context.Background(), store.LoginState{Provider: "dev", Nonce: "n", Verifier: "v"})
	// A different browser (no sign-in cookie) brings a valid state: refused.
	r, err := client(t, false).Get(ts.URL + "/auth/callback/dev?" + url.Values{"state": {state}, "code": {auth.DevCode("a@b.c", "A", "n")}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback without the sign-in cookie = %d", r.StatusCode)
	}
}

func TestRefusedDirectoryShowsMessage(t *testing.T) {
	ts, _ := newTestServer(t, refusingProvider{})
	c := client(t, false)
	r, err := c.Post(ts.URL+"/signin/microsoft", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(r.Header.Get("Location"))
	if loc.Host != "login.microsoftonline.com" {
		t.Fatalf("redirect to %s", loc)
	}
	r, _ = c.Get(ts.URL + "/auth/callback/microsoft?" + url.Values{"state": {loc.Query().Get("state")}, "code": {"c"}}.Encode())
	if r.StatusCode != http.StatusForbidden || !strings.Contains(body(t, r), "may not sign in to Besfort") {
		t.Fatalf("refused directory = %d", r.StatusCode)
	}
}

func TestGoogleRefusalsSayWhatToDo(t *testing.T) {
	for why, want := range map[error]string{
		auth.ErrTenantNotAllowed: "Your organization may not sign in",
		auth.ErrPrivateAccount:   "private Google account",
		auth.ErrNoMFA:            "Turn on 2-Step Verification",
		auth.ErrMFAUnknown:       "Google did not say",
	} {
		ts, _ := newTestServer(t, refusingGoogle{why: why})
		c := client(t, false)
		r, err := c.Post(ts.URL+"/signin/google", "application/x-www-form-urlencoded", nil)
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := url.Parse(r.Header.Get("Location"))
		if policy := r.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "form-action 'self' https://"+loc.Host+";") {
			t.Errorf("the browser refuses the way to %s: %s", loc.Host, policy)
		}
		r, _ = c.Get(ts.URL + "/auth/callback/google?" + url.Values{"state": {loc.Query().Get("state")}, "code": {"c"}}.Encode())
		if page := body(t, r); r.StatusCode != http.StatusForbidden || !strings.Contains(page, want) || strings.Contains(page, "Microsoft") {
			t.Errorf("%v = %d: %s", why, r.StatusCode, page)
		}
	}
}

func TestCrossSitePostIsBlocked(t *testing.T) {
	ts, _ := newTestServer(t, &auth.Dev{})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/signin/dev", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d, want 403", r.StatusCode)
	}
}

// longError is a sign-in service that answers with a long error.
type longError struct{ auth.Dev }

func (longError) Exchange(context.Context, string, string, string) (store.Identity, error) {
	return store.Identity{}, errors.New(strings.Repeat("a", 5000))
}

// Every page reads only a small form, and the log gets no long texts from outside.
func TestLargeForms(t *testing.T) {
	local, _ := url.Parse("http://localhost:8080")
	var written strings.Builder
	log := slog.New(slog.NewTextHandler(&written, nil))
	st := newMem()
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, nil, log, "test", &longError{})
	if err != nil {
		t.Fatal(err)
	}
	clients, err := oauth.New(t.Context(), local, silentTenants{}, log, func(string, string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithAIAccess(gateway.New(nil, nil, nil, log, "test")).ConnectClients(clients)
	u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", Subject: "a"})
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := st.CreateSession(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		path, session string
		least, most   int
	}{
		{"/signin/dev", session, 1, 17 << 10}, {"/dev/signin", session, 1, 17 << 10}, {oauth.TokenPath, session, 1, 17 << 10},
		{oauth.RevokePath, session, 1, 17 << 10}, {"/clients/x/rename", session, 1, 17 << 10},
		// A choice of devices is longer, and nobody reads it for a stranger.
		{oauth.AuthorizePath, session, 1, 513 << 10}, {"/clients/x/devices", session, 0, 513 << 10},
		{oauth.AuthorizePath, "", 0, 0}, {"/clients/x/devices", "", 0, 0},
	} {
		path := x.path
		form := strings.NewReader("next=" + strings.Repeat("a", 1<<20))
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, form)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "besfort_session", Value: x.session})
		srv.Handler().ServeHTTP(httptest.NewRecorder(), r)
		if read := 1<<20 + len("next=") - form.Len(); read < x.least || read > x.most {
			t.Errorf("%s reads %d bytes of a large form", path, read)
		}
	}
	state, err := st.SaveLoginState(t.Context(), store.LoginState{Provider: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("A", 5000)
	for _, q := range [][2]string{{"GET", "/" + long}, {long, "/"}, {"GET", "/auth/callback/dev?error=" + long}, {"GET", "/auth/callback/dev?state=" + state}} {
		written.Reset()
		r := httptest.NewRequestWithContext(t.Context(), q[0], q[1], nil)
		r.AddCookie(&http.Cookie{Name: "besfort_signin", Value: state})
		srv.Handler().ServeHTTP(httptest.NewRecorder(), r)
		if n := written.Len(); n == 0 || n > 2000 {
			t.Errorf("%d bytes in the log for %.30s", n, q)
		}
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}
