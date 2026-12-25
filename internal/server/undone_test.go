package server

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/store"
)

// Somebody whose sign-in ends while they fill in a form comes back to its page, and hears once that nothing has changed.
func TestAButtonAfterTheSignInEnded(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	const says = "because you were signed out"
	for path, page := range map[string]string{
		"/relay/code":              "/relay",
		"/users/x/role":            "/users",
		"/clients/x/rename":        "/clients",
		"/clients/x/limits":        "/clients",
		"/clients/x/devices":       "/clients/x/devices",
		"/oauth/authorize?a=1&b=2": "/oauth/authorize?a=1&b=2",
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
		w := httptest.NewRecorder()
		p.srv.needUser(w, r)
		want := "/signin?" + url.Values{"next": {page}}.Encode()
		if to := w.Header().Get("Location"); w.Code != http.StatusSeeOther || to != want {
			t.Errorf("%s leads to %d %s", path, w.Code, to)
		}
	}

	// The script sends the form for a finding and shows only a part of the page. It hears where to go. A part that
	// refreshes itself is no button.
	for method, said := range map[string]bool{http.MethodPost: true, http.MethodGet: false} {
		r := httptest.NewRequestWithContext(t.Context(), method, acceptPath, nil)
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		p.srv.needUser(w, r)
		to := w.Header().Get("HX-Redirect")
		if w.Code != http.StatusUnauthorized || !strings.HasPrefix(to, "/signin?next=%2Fdevices") || strings.Contains(w.Header().Get("Set-Cookie"), p.srv.undoneCookie()+"=1;") != said {
			t.Errorf("%s of a part: %d to %q, cookie %q", method, w.Code, to, w.Header().Get("Set-Cookie"))
		}
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	at, _ := url.Parse(p.url)
	open := func(path string) string {
		t.Helper()
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, p.url+path, nil)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return body(t, res)
	}
	// A page is no button.
	open("/relay")
	if n := len(jar.Cookies(at)); n != 0 {
		t.Errorf("a page leaves %d cookies", n)
	}
	res, err := c.Post(p.url+"/relay/code", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if strings.Contains(open("/signin"), says) {
		t.Error("the page for signing in says it already")
	}
	jar.SetCookies(at, []*http.Cookie{p.cookies[p.alice.ID]})
	part := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/relay", nil)
	part.Header.Set("HX-Request", "true")
	part.AddCookie(&http.Cookie{Name: p.srv.undoneCookie(), Value: "1"})
	if w := httptest.NewRecorder(); p.srv.undone(w, part) || w.Header().Get("Set-Cookie") != "" {
		t.Error("a part of a page takes it, and the page does not say it any more")
	}
	if page := open("/relay"); !strings.Contains(page, says) || !strings.Contains(page, `data-user="`+p.alice.ID+`"`) {
		t.Errorf("the page after the sign-in does not say it: %s", page)
	}
	// What somebody typed comes back only for them. An address can belong to two people, also in two organizations.
	twin, err := p.st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "twin", Subject: "twin", Email: p.alice.Email, Name: "Twin", TenantName: "twin"})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := p.st.CreateSession(t.Context(), twin)
	if err != nil {
		t.Fatal(err)
	}
	p.cookies[twin.ID] = &http.Cookie{Name: p.cookies[p.alice.ID].Name, Value: token}
	if _, page := p.get(t, &twin, "/relay"); twin.Email != p.alice.Email || !strings.Contains(page, `data-user="`+twin.ID+`"`) || strings.Contains(page, p.alice.ID) {
		t.Errorf("two people with one address: %s", page)
	}
	if strings.Contains(open("/relay"), says) {
		t.Error("it stands there twice")
	}
}

// A page about a problem leads on to where somebody can do something.
func TestTheWayOnFromAProblem(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	link := func(page string) string {
		_, rest, _ := strings.Cut(page, `<main`)
		i := strings.LastIndex(rest, "<a href=")
		if i < 0 {
			return ""
		}
		a, _, _ := strings.Cut(rest[i+len("<a href="):], "</a>")
		to, text, _ := strings.Cut(a, " ")
		if strings.HasPrefix(text, "data-back") {
			to = "back, or " + to
		}
		return to + a[strings.LastIndex(a, ">"):]
	}
	for path, want := range map[string]string{
		"/nothing":      `"/">Back to the start`,
		"/audit/77":     `"/audit">See the audit trail`,
		"/signin/x":     `"/">Back to the start`, // only a form leads there
		"/clients/x/no": `"/">Back to the start`,
	} {
		if _, page := p.get(t, &p.alice, path); link(page) != want {
			t.Errorf("%s leads to %s, want %s", path, link(page), want)
		}
	}
	if _, page := p.post(t, p.alice, "/users/"+p.alice.ID+"/remove"); link(page) != `"/users">See the users` { // the only admin
		t.Errorf("the only admin is led to %s", link(page))
	}
	show := func(method, path string, status int) string {
		w := httptest.NewRecorder()
		p.srv.problem(w, httptest.NewRequestWithContext(t.Context(), method, path, nil), status, "x", "y")
		return link(w.Body.String())
	}
	for _, c := range []struct {
		method, path string
		status       int
		want         string
	}{
		{"GET", "/audit?q=a&before=7", http.StatusServiceUnavailable, `"/audit?q=a&amp;before=7">Try again`},
		{"GET", "/devices", http.StatusTooManyRequests, `"/devices">Try again`},
		{"POST", "/users/x/role", http.StatusServiceUnavailable, `"/">Back to the start`},
		{"GET", "/auth/callback/dev?code=x", http.StatusServiceUnavailable, `"/">Back to the start`}, // a code works only once
		{"GET", "/devices", http.StatusForbidden, `"/">Back to the start`},
	} {
		if got := show(c.method, c.path, c.status); got != c.want {
			t.Errorf("%s %s with %d leads to %s, want %s", c.method, c.path, c.status, got, c.want)
		}
	}
}

// After a crash, a person gets a page and a program one line.
func TestAfterACrash(t *testing.T) {
	p := newPortal(t)
	h := p.srv.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a secret") }))
	for accept, page := range map[string]bool{"text/html,*/*;q=0.8": true, "application/json, text/event-stream": false, "": false} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/devices", nil)
		r.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		got := w.Body.String()
		if w.Code != http.StatusInternalServerError || strings.Contains(got, "<main") != page || !strings.Contains(got, "Something went wrong") || strings.Contains(got, "a secret") || strings.Contains(got, "docs/problems.md") != page {
			t.Errorf("%q gets %d: %s", accept, w.Code, got)
		}
	}
}
