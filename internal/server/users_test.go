package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// change posts the form of a button on the page "Users".
func (p *portal) change(t *testing.T, by store.User, id, what, role string) (status int, to string) {
	t.Helper()
	req, _ := http.NewRequest("POST", p.url+"/users/"+id+"/"+what, strings.NewReader(url.Values{"role": {role}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(p.cookies[by.ID])
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, r)
	return r.StatusCode, r.Header.Get("Location")
}

func TestUsersPage(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)

	// A viewer has no menu entry, no page and no way around it. Nor has another organization.
	if _, page := p.get(t, &bob, "/"); strings.Contains(page, ">Connect a relay<") || !strings.Contains(page, "An admin has to connect one first.") {
		t.Error("the start page offers a viewer to connect a relay")
	}
	// The address comes from the settings, whatever name the request has. One that is only for this computer helps nobody.
	users := func() string {
		_, page := p.get(t, &p.alice, "/users")
		return strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, " ")), " ")
	}
	if text := users(); !strings.Contains(text, "The address of this Besfort works only on this computer") || strings.Contains(text, "Send them this address.") {
		t.Errorf("an address that is only for this computer: %s", text)
	}
	local := p.srv.cfg.PublicURL
	p.srv.cfg.PublicURL = &url.URL{Scheme: "http", Host: "besfort.example.com"} // with https, the cookie would have another name
	text := users()
	p.srv.cfg.PublicURL = local
	if !strings.Contains(text, "Let a colleague in Send them this address.") || !strings.Contains(text, "Then add them there first. http://besfort.example.com Copy") || strings.Contains(text, "your own network") {
		t.Errorf("the page doesn't say how a colleague gets in: %s", text)
	}
	for host, want := range map[string]bool{"localhost": true, "besfort.localhost": true, "127.0.0.1": true, "127.0.1.1": true, "::1": true, "::ffff:127.0.0.1": true, "LOCALHOST": true, "localhost.": true, "besfort.localhost.": true, "notlocalhost": false, "besfort.example.com": false, "192.168.1.20": false, "localhost.example.com": false, "": false} {
		if onlyHere(host) != want {
			t.Errorf("%q is only for this computer: %v", host, !want)
		}
	}
	if _, page := p.get(t, &p.alice, "/"); !strings.Contains(page, ">Connect a relay<") || !strings.Contains(page, `href="https://besfort.ai/devices"`) {
		t.Error("the start page doesn't offer an admin to connect a relay, or doesn't say which devices work")
	}
	if _, page := p.get(t, &bob, "/"); strings.Contains(page, `href="/users"`) {
		t.Error("a viewer sees the menu entry")
	}
	if status, page := p.get(t, &bob, "/users"); status != http.StatusForbidden || strings.Contains(page, p.alice.Email) {
		t.Errorf("a viewer opens the page: %d", status)
	}
	for _, c := range []struct {
		by         store.User
		id         string
		what, role string
		want       int
	}{
		{bob, bob.ID, "role", "admin", http.StatusForbidden},
		{bob, p.alice.ID, "remove", "", http.StatusForbidden},
		{bob, p.alice.ID, "restore", "", http.StatusForbidden},
		{p.carol, bob.ID, "role", "admin", http.StatusNotFound},
		{p.carol, bob.ID, "remove", "", http.StatusNotFound},
		{p.alice, p.alice.ID, "remove", "", http.StatusConflict},
		{p.alice, p.alice.ID, "role", "viewer", http.StatusConflict},
		{p.alice, bob.ID, "role", "owner", http.StatusBadRequest},
	} {
		if status, _ := p.change(t, c.by, c.id, c.what, c.role); status != c.want {
			t.Errorf("%s: %s %s = %d, want %d", c.by.DisplayName, c.what, c.role, status, c.want)
		}
	}
	if r, _, err := p.trail.List(t.Context(), p.alice.TenantID, audit.Filter{}); err != nil || len(r) != 0 {
		t.Errorf("refused changes left records: %+v %v", r, err)
	}
	_, page := p.get(t, &p.alice, "/users")
	if !strings.Contains(page, "The only admin.") || !strings.Contains(page, bob.Email) || strings.Contains(page, p.carol.Email) {
		t.Errorf("the page: %s", page)
	}

	// Remove Bob: his session ends, the page offers to let him in again, the trail says who did it.
	if status, to := p.change(t, p.alice, bob.ID, "remove", ""); status != http.StatusSeeOther || to != "/users" {
		t.Fatalf("remove = %d %s", status, to)
	}
	if status, _ := p.get(t, &bob, "/audit"); status != http.StatusSeeOther {
		t.Errorf("a removed person still reads the audit trail: %d", status)
	}
	if _, page := p.get(t, &p.alice, "/users"); !strings.Contains(page, `action="/users/`+bob.ID+`/restore"`) || strings.Contains(page, `action="/users/`+bob.ID+`/role"`) {
		t.Errorf("after the removal: %s", page)
	}
	if _, page := p.get(t, &p.alice, "/audit?kind=changes"); !strings.Contains(page, "Person removed") || len(calls(page)) != 1 {
		t.Errorf("the changes: %s", page)
	}
	_, page = p.get(t, &p.alice, "/audit/1")
	if _, page, _ = strings.Cut(page, "<main"); !strings.Contains(page, p.alice.DisplayName) || !strings.Contains(page, ">Admin<") || !strings.Contains(page, bob.ID) {
		t.Errorf("the record: %s", page)
	}

	// Let in again, and an admin from now on. The trail shows both roles.
	for _, what := range []string{"restore", "role"} {
		if status, _ := p.change(t, p.alice, bob.ID, what, "admin"); status != http.StatusSeeOther {
			t.Fatalf("%s = %d", what, status)
		}
	}
	if _, page := p.get(t, &p.alice, "/audit"); !strings.Contains(page, bob.DisplayName+": Viewer to Admin") || !strings.Contains(page, "Person let in again") {
		t.Errorf("the changed role: %s", page)
	}
	if _, page := p.get(t, &p.alice, "/audit/3"); !strings.Contains(page, ">Viewer<") {
		t.Errorf("the record of the changed role: %s", page)
	}

	// With two admins either can go. Whoever gives it up lands on a page they may still see.
	if _, page := p.get(t, &p.alice, "/users"); strings.Contains(page, "The only admin.") || strings.Count(page, "(you)") != 1 || strings.Count(page, "Make viewer") != 2 {
		t.Errorf("the page with two admins: %s", page)
	}
	if status, to := p.change(t, p.alice, p.alice.ID, "role", "viewer"); status != http.StatusSeeOther || to != "/" {
		t.Errorf("an admin becomes a viewer: %d %s", status, to)
	}
}

// says is a sign-in with Microsoft that says this about a guest.
type says struct {
	refusingProvider
	guest *string
}

func (s says) Exchange(context.Context, string, string, string) (store.Identity, error) {
	return store.Identity{IdP: "entra", IdPTenantID: "new", Subject: "pat", Email: "pat@new.example", Name: "Pat", TenantName: "new.example", Guest: *s.guest}, nil
}

// Without the claim "acct" nobody becomes the first admin. With it, the next sign-in simply works.
func TestFirstAdminNeedsTheAccountType(t *testing.T) {
	p := newPortal(t)
	guest := ""
	p.srv.providers["microsoft"] = says{guest: &guest}
	p.srv.cfg.EntraClientID, p.srv.cfg.AllowedTenantIDs = "client", []string{"new"}
	c := client(t, false)
	signIn := func() (*http.Response, string) {
		t.Helper()
		r, err := c.Post(p.url+"/signin/microsoft", "application/x-www-form-urlencoded", nil)
		if err != nil {
			t.Fatal(err)
		}
		to, _ := url.Parse(r.Header.Get("Location"))
		if r, err = c.Get(p.url + "/auth/callback/microsoft?" + url.Values{"state": {to.Query().Get("state")}, "code": {"c"}}.Encode()); err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	home := func() string {
		t.Helper()
		r, err := c.Get(p.url + "/")
		if err != nil {
			t.Fatal(err)
		}
		return body(t, r)
	}
	r, page := signIn()
	if r.StatusCode != http.StatusForbidden || !strings.Contains(page, "Nobody can become the admin yet") || !strings.Contains(page, "&#34;acct&#34; claim") || !strings.Contains(page, "docs/setup.md#1-register-the-app-in-microsoft-entra") {
		t.Errorf("without the claim: %d %s", r.StatusCode, page)
	}
	for _, cookie := range r.Cookies() {
		if cookie.Name == p.srv.sessionCookie() && cookie.Value != "" {
			t.Error("a refused sign-in gives a session")
		}
	}
	if page := home(); strings.Contains(page, "You are") {
		t.Errorf("signed in although it was refused: %s", page)
	}
	guest = store.GuestNo
	if r, page := signIn(); r.StatusCode != http.StatusSeeOther || !strings.Contains(home(), "You are Admin") {
		t.Errorf("with the claim: %d %s", r.StatusCode, page)
	}
	guest = "" // it is gone again, and there is an admin now
	if r, page := signIn(); r.StatusCode != http.StatusSeeOther || !strings.Contains(home(), "You are Admin") {
		t.Errorf("the admin without the claim: %d %s", r.StatusCode, page)
	}
}

// The first person of a directory becomes the admin, but not a guest. The pages say what is missing.
func TestFirstAdminAndGuests(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	p.srv.cfg.EntraClientID, p.srv.cfg.AllowedTenantIDs = "client", []string{"directory", "silent"}
	signIn := func(directory, name, domain, guest string) store.User {
		t.Helper()
		u, err := p.st.UpsertUser(t.Context(), store.Identity{IdP: "entra", IdPTenantID: directory, Subject: name, Email: name + "@" + domain, Name: name, TenantName: domain, Guest: guest})
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := p.st.CreateSession(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		p.cookies[u.ID] = &http.Cookie{Name: p.srv.sessionCookie(), Value: token}
		return u
	}
	const missing, note = "There is no admin yet", "Besfort cannot tell whether that is a guest"
	gus := signIn("directory", "Gus", "partner.example", store.GuestYes)
	if _, page := p.get(t, &gus, "/"); !strings.Contains(page, missing) || !strings.Contains(page, "You are Viewer") || strings.Contains(strings.ReplaceAll(page, gus.Email, ""), "partner.example") {
		t.Errorf("a guest who comes first sees: %s", page)
	}
	mia := signIn("directory", "Mia", "customer.example", store.GuestNo)
	if _, page := p.get(t, &gus, "/"); strings.Contains(page, missing) {
		t.Error("the guest still hears that there is no admin")
	}
	if _, page := p.get(t, &mia, "/users"); strings.Count(page, ">Guest<") != 1 || strings.Contains(page, note) || !strings.Contains(page, "signed in at customer.example.") {
		t.Errorf("the users: %s", page)
	}
	// Before, somebody could become the first admin although Microsoft didn't say whether that is a guest.
	ann := signIn("silent", "Ann", "silent.example", store.GuestNo)
	if err := p.own.InTenant(t.Context(), ann.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE users SET guest = ''`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, page := p.get(t, &ann, "/users"); !strings.Contains(page, note) || !strings.Contains(page, "Is Ann the right admin?") || strings.Contains(page, ">Guest<") {
		t.Errorf("without the claim: %s", page)
	}
	bob := signIn("silent", "Bob", "silent.example", "")
	for _, c := range []struct {
		by       store.User
		id, what string
	}{{ann, bob.ID, "role"}, {bob, ann.ID, "remove"}, {bob, ann.ID, "restore"}, {bob, ann.ID, "role"}} {
		if status, _ := p.change(t, c.by, c.id, c.what, "admin"); status != http.StatusSeeOther {
			t.Fatalf("%s: %d", c.what, status)
		}
		// Ann is an admin after the first step, removed after the second, a viewer after the third.
		if _, page := p.get(t, &bob, "/users"); strings.Contains(page, note) != (c.what == "role") {
			t.Errorf("the note after %q", c.what)
		}
	}
	ann = signIn("silent", "Ann", "silent.example", store.GuestNo)
	if _, page := p.get(t, &ann, "/users"); strings.Contains(page, note) {
		t.Error("the note stays after the directory said it")
	}
}
