package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/store"
)

func TestSignIns(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	first := p.cookies[bob.ID]
	another := func(u store.User) *http.Cookie {
		t.Helper()
		token, _, err := p.st.CreateSession(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: first.Name, Value: token}
	}
	// works says whether somebody with this cookie is signed in.
	works := func(c *http.Cookie) bool {
		t.Helper()
		_, err := p.st.UserBySession(t.Context(), c.Value)
		return err == nil
	}
	const button = "Sign out everywhere else"

	if _, page := p.get(t, &bob, "/sign-ins"); strings.Count(page, "Since <time") != 1 || !strings.Contains(page, "This browser") || strings.Contains(page, button) {
		t.Errorf("one sign-in: %s", page)
	}
	second := another(bob)
	if _, page := p.get(t, &bob, "/sign-ins"); strings.Count(page, "Since <time") != 2 || strings.Count(page, "This browser") != 1 || !strings.Contains(page, button) {
		t.Errorf("two sign-ins: %s", page)
	}
	if status, _ := p.get(t, nil, "/sign-ins"); status != http.StatusSeeOther {
		t.Errorf("the page without a sign-in: %d", status)
	}

	// The others end. This one stays, and so do those of other people.
	req, _ := http.NewRequest("POST", p.url+"/sign-ins/end", nil)
	req.AddCookie(first)
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, r)
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/sign-ins" {
		t.Errorf("ending the others = %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if !works(first) || works(second) || !works(p.cookies[p.alice.ID]) || !works(p.cookies[p.carol.ID]) {
		t.Error("not exactly the other sign-ins of this person ended")
	}
	p.past(t, bob, `INSERT INTO sessions (token_hash, tenant_id, user_id, created_at, expires_at)
		VALUES ('\x01', '`+bob.TenantID+`', '`+bob.ID+`', now() - interval '9 hours', now() - interval '1 hour')`) // one that is over by itself
	if _, page := p.get(t, &bob, "/sign-ins"); strings.Count(page, "Since <time") != 1 || !strings.Contains(page, "This browser") || strings.Contains(page, button) {
		t.Errorf("the page after it: %s", page)
	}

	// An admin ends all of them. The person can sign in again.
	if _, page := p.get(t, &p.alice, "/users"); !strings.Contains(page, `action="/users/`+bob.ID+`/signout"`) || strings.Contains(page, `action="/users/`+p.alice.ID+`/signout"`) {
		t.Errorf("the page of the users: %s", page)
	}
	if status, _ := p.change(t, bob, p.alice.ID, "signout", ""); status != http.StatusForbidden || !works(p.cookies[p.alice.ID]) {
		t.Errorf("a viewer signs an admin out: %d", status)
	}
	if status, _ := p.change(t, p.carol, bob.ID, "signout", ""); status != http.StatusNotFound || !works(first) {
		t.Errorf("another organization signs somebody out: %d", status)
	}
	if status, to := p.change(t, p.alice, bob.ID, "signout", ""); status != http.StatusSeeOther || to != "/users" || works(first) || !works(p.cookies[p.alice.ID]) {
		t.Errorf("an admin signs somebody out: %d %s", status, to)
	}
	if !works(another(bob)) {
		t.Error("the person cannot sign in again")
	}
	if _, page := p.get(t, &p.alice, "/audit?kind=changes"); !strings.Contains(page, "Person signed out") || len(calls(page)) != 1 {
		t.Errorf("the changes: %s", page)
	}
}
