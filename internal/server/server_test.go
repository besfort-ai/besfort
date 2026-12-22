package server

import (
	"context"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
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
		role = "owner"
	}
	m.n++
	u := store.User{ID: id.Subject, TenantID: "t1", TenantName: id.TenantName, Email: id.Email, DisplayName: id.Name, Role: role}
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
	delete(m.sessions, tok)
	return nil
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
	ls, ok := m.states[st]
	if !ok {
		return store.LoginState{}, store.ErrNotFound
	}
	delete(m.states, st)
	return ls, nil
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
	if r.StatusCode != 200 || !strings.HasPrefix(body(t, r), "ok test") {
		t.Fatal("healthz")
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

	st.down = true
	r, _ = http.Get(ts.URL + "/readyz")
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readyz with the database down = %d", r.StatusCode)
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
	if r.Request.URL.Path != "/" || !strings.Contains(home, "Welcome, Pat Example") || !strings.Contains(home, "Owner") {
		t.Fatalf("expected the home page as owner, got %s: %.300s", r.Request.URL, home)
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
	if r.StatusCode != http.StatusForbidden || !strings.Contains(body(t, r), "cannot sign in to this portal") {
		t.Fatalf("refused directory = %d", r.StatusCode)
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
