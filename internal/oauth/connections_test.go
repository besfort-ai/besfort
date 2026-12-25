package oauth_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	xoauth2 "golang.org/x/oauth2"
)

// open gets a page as the person sees it.
func (p *person) open(path string) string {
	p.t.Helper()
	res, err := p.http.Get(p.app + path)
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		p.t.Fatalf("%s: %d", path, res.StatusCode)
	}
	return string(b)
}

// change renames or removes a connection by its address, whether or not the page shows a button.
func (p *person) change(id, what, name string) int {
	p.t.Helper()
	res, err := p.http.PostForm(p.app+"/clients/"+id+"/"+what, url.Values{"name": {name}})
	if err != nil {
		p.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// offers reports whether the page has the form for it.
func (p *person) offers(id, what string) bool {
	p.t.Helper()
	_, form, found := strings.Cut(p.open("/clients"), `method="post" action="/clients/`+id+"/"+what+`"`)
	form, _, _ = strings.Cut(form, "</form>")
	return found && (what != "rename" || strings.Contains(form, `<input name="name"`))
}

func TestConnectedClients(t *testing.T) {
	w := newWorld(t, nil)
	// The first person of an organization is its admin, the others are viewers.
	admin, ann, bob, stranger := w.signIn("admin@example.com"), w.signIn("ann@example.com"), w.signIn("bob@example.com"), w.signIn("sam@other.example")
	id := func(got tokens) string {
		c, err := w.oauth.Check(t.Context(), got.Access)
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	const minute = "2 January 2006 at 15:04 UTC"
	before := time.Now().UTC().Format(minute)
	laptop, desk := ann.connect("Ann laptop"), ann.connect("Ann desk")
	bobs, others := bob.connect("Bob laptop"), stranger.connect("Sam laptop")
	bob.answer(bob.ask(xoauth2.GenerateVerifier()), "allow", "Not finished") // this client never comes back

	for who, c := range map[*person]struct{ sees, not []string }{
		admin:    {[]string{"Ann laptop", "Ann desk", "Bob laptop", "ann@example.com"}, []string{"Sam laptop", "Not finished"}},
		ann:      {[]string{"Ann laptop", "Ann desk", w.app + "/mcp"}, []string{"Bob laptop", "Sam laptop"}},
		stranger: {[]string{"Sam laptop"}, []string{"Ann laptop", "Ann desk", "Bob laptop"}},
	} {
		page := who.open("/clients")
		site, _ := url.Parse(w.clientID)
		c.sees = append(c.sees, "Test &lt;i&gt;Client ("+site.Host+")")
		if !strings.Contains(page, before) && !strings.Contains(page, time.Now().UTC().Format(minute)) {
			t.Error("a list does not show since when")
		}
		for _, s := range c.sees {
			if !strings.Contains(page, s) {
				t.Errorf("a list does not show %q", s)
			}
		}
		for _, s := range c.not {
			if strings.Contains(page, s) {
				t.Errorf("a list shows %q", s)
			}
		}
	}

	if n := strings.Count(ann.open("/clients"), "Never"); n != 2 {
		t.Errorf("%d of two connections were never used", n)
	}
	if !w.works(laptop.Access) || strings.Count(ann.open("/clients"), "Never") != 1 {
		t.Error("the time of the last use is missing")
	}

	// Everybody finds the buttons for what they may do, and no other.
	for what, wrong := range map[string]bool{
		"Ann can't rename her own":          !ann.offers(id(laptop), "rename"),
		"Ann can't remove her own":          !ann.offers(id(laptop), "remove"),
		"the admin can't remove Ann's":      !admin.offers(id(laptop), "remove"),
		"the admin sees a rename for Ann's": admin.offers(id(laptop), "rename"),
		"the admin sees Ann's as their own": strings.Contains(admin.open("/clients"), ">You<"),
		"Ann does not see hers as her own":  strings.Count(ann.open("/clients"), ">You<") != 2,
	} {
		if wrong {
			t.Error("on the page: " + what)
		}
	}

	// Nobody changes what isn't theirs, also not without the page. The admin may remove, not rename.
	for what, got := range map[string]int{
		"a viewer removes":                          bob.change(id(laptop), "remove", ""),
		"a viewer renames":                          bob.change(id(laptop), "rename", "x"),
		"the admin renames":                         admin.change(id(laptop), "rename", "x"),
		"the admin of another organization removes": stranger.change(id(laptop), "remove", ""),
	} {
		if got != http.StatusNotFound {
			t.Errorf("%s the connection of somebody else: %d", what, got)
		}
	}
	nobody := &person{world: ann.world, http: &http.Client{Transport: ann.http.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}} // without the cookie
	if got := nobody.change(id(laptop), "remove", ""); got != http.StatusSeeOther {
		t.Errorf("somebody who is signed out removes a connection: %d", got)
	}
	if !w.works(laptop.Access) || !strings.Contains(ann.open("/clients"), "Ann laptop") {
		t.Error("the connection was changed all the same")
	}

	if got := ann.change(id(laptop), "rename", " "); got != http.StatusBadRequest {
		t.Errorf("an empty name: %d", got)
	}
	if got := ann.change("urn:uuid:"+id(laptop), "remove", ""); got != http.StatusNotFound {
		t.Errorf("an id in another form: %d", got)
	}
	ann.change(id(laptop), "rename", "Ann <b>train</b>")
	if page := ann.open("/clients"); !strings.Contains(page, "Ann &lt;b&gt;train") || strings.Contains(page, "<b>train") || strings.Contains(page, "Ann laptop") {
		t.Error("the new name is missing, or it is not shown as plain text")
	}
	c, err := w.oauth.Check(t.Context(), laptop.Access)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.owner.Exec(t.Context(), `ALTER TABLE audit_records RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if got := ann.change(c.ID, "remove", ""); got != http.StatusServiceUnavailable || !w.works(laptop.Access) {
		t.Errorf("removed without a record: %d", got)
	}
	if _, err := w.owner.Exec(t.Context(), `ALTER TABLE away RENAME TO audit_records`); err != nil {
		t.Fatal(err)
	}
	bobsID := id(bobs)
	ann.change(id(laptop), "remove", "")
	admin.change(bobsID, "remove", "")
	if page := admin.open("/audit?kind=changes"); strings.Count(page, "AI client removed") != 2 || !strings.Contains(page, "Ann &lt;b&gt;train&lt;/b&gt; of ann, by ann<") || !strings.Contains(page, "Bob laptop of bob, by admin<") {
		t.Errorf("the records of the removals: %s", page)
	}
	if page := stranger.open("/audit?kind=changes"); strings.Contains(page, "AI client removed") {
		t.Error("another organization sees a removal")
	}
	_, page, _ := strings.Cut(admin.open("/audit/2"), "<main") // the top of the page shows a role too
	by, err := w.oauth.Check(t.Context(), admin.connect("Desk").Access)
	if err != nil || !strings.Contains(page, bobsID) || !strings.Contains(page, by.User.ID) || !strings.Contains(page, ">Admin<") {
		t.Errorf("the record of the admin: %v %s", err, page)
	}
	if w.works(laptop.Access) || w.works(bobs.Access) || w.refresh(bobs.Refresh).Error != "invalid_grant" {
		t.Error("a removed connection still has access")
	}
	if !w.works(desk.Access) || !w.works(others.Access) || strings.Contains(admin.open("/clients"), "Bob laptop") {
		t.Error("removing a connection must end that one and no other")
	}
	w.oauth.SetNow(func() time.Time { return time.Now().AddDate(0, 0, 31) })
	if strings.Contains(ann.open("/clients"), "Ann desk") {
		t.Error("a connection that has expired is listed")
	}
}

// Removing a connection takes the connection first and then its tokens. A client that refreshes at
// the same moment has to do it in the same order, or the two block each other.
func TestRemoveDuringARefresh(t *testing.T) {
	w := newWorld(t, nil)
	got := w.signIn("ann@example.com").connect("Laptop")
	c, err := w.oauth.Check(t.Context(), got.Access)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }() // otherwise a failed test waits for it
	if _, err := tx.Exec(t.Context(), `SELECT set_config('besfort.tenant_id', $1, true)`, c.User.TenantID); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(t.Context(), `SELECT 1 FROM ai_connections WHERE id = $1 FOR UPDATE`, c.ID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal(err, tag)
	}
	done := make(chan struct{})
	go func() { defer close(done); w.refresh(got.Refresh) }()
	for waiting := 0; waiting == 0; {
		select {
		case <-done:
			t.Fatal("the refresh did not wait for the removal")
		case <-time.After(5 * time.Millisecond):
		}
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))`, tx.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM ai_tokens WHERE connection_id = $1 FOR UPDATE NOWAIT`, c.ID); err != nil {
		t.Errorf("the refresh holds a token that the removal needs: %v", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-done
}
