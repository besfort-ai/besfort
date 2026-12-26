package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/jackc/pgx/v5"
	xoauth2 "golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/store"
)

type tokens struct {
	Status  int
	Error   string `json:"error"`
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Expires int    `json:"expires_in"`
	Scope   string `json:"scope"`
}

func (w *world) post(address string, form url.Values) (got tokens) {
	w.t.Helper()
	res, err := http.PostForm(address, form)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	_ = json.NewDecoder(res.Body).Decode(&got)
	got.Status = res.StatusCode
	for _, s := range []string{got.Access, got.Refresh} {
		if s != "" {
			w.secrets = append(w.secrets, s)
		}
	}
	return got
}

func (w *world) redeem(code, verifier string) tokens {
	w.t.Helper()
	return w.post(w.token, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {w.clientID}, "redirect_uri": {returnTo}, "resource": {w.app + "/mcp"}})
}

func (w *world) refresh(token string) tokens {
	w.t.Helper()
	return w.post(w.token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {w.clientID}})
}

// connect goes the whole way for one connection.
func (p *person) connect(name string) tokens {
	p.t.Helper()
	verifier := xoauth2.GenerateVerifier()
	_, q := p.answer(p.ask(verifier), "allow", name)
	got := p.redeem(q.Get("code"), verifier)
	if got.Status != http.StatusOK || got.Access == "" || got.Refresh == "" {
		p.t.Fatalf("no tokens: %d %s", got.Status, got.Error)
	}
	return got
}

// Some clients ask for more than there is. They get in, and the answer says what they really got.
func TestAClientIsToldWhatItMayDo(t *testing.T) {
	w := newWorld(t, nil)
	p := w.signIn("pat@example.com")
	for _, wants := range []string{"", "read", "openid offline_access", "read write"} {
		verifier := xoauth2.GenerateVerifier()
		ask := w.ask(verifier)
		ask.Set("scope", wants)
		_, q := p.answer(ask, "allow", "")
		got := p.redeem(q.Get("code"), verifier)
		if got.Status != http.StatusOK || got.Scope != "read" {
			t.Errorf("asked for %q: %d %s, may do %q", wants, got.Status, got.Error, got.Scope)
		}
		if again := p.refresh(got.Refresh); again.Status != http.StatusOK || again.Scope != "read" {
			t.Errorf("asked for %q, later: %d %s, may do %q", wants, again.Status, again.Error, again.Scope)
		}
	}
}

// call sends the first message of an MCP client.
func (w *world) call(token string) (status int, body string, h http.Header) {
	w.t.Helper()
	r, _ := http.NewRequest(http.MethodPost, w.app+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Host = "besfort.example.com" // as a proxy on the same computer passes it on
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

func (w *world) works(token string) bool {
	w.t.Helper()
	status, body, _ := w.call(token)
	if status != http.StatusOK && status != http.StatusUnauthorized {
		w.t.Fatalf("status %d", status)
	}
	return status == http.StatusOK && strings.Contains(body, `"name":"besfort"`)
}

func (w *world) getJSON(address string) map[string]any {
	w.t.Helper()
	res, err := http.Get(address)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	var got map[string]any
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		w.t.Fatal(address, err)
	}
	return got
}

// discover finds the addresses like a client does, from the MCP address alone.
func (w *world) discover() {
	w.t.Helper()
	status, _, h := w.call("")
	_, metadata, _ := strings.Cut(h.Get("WWW-Authenticate"), `resource_metadata="`)
	metadata, _, _ = strings.Cut(metadata, `"`)
	if status != http.StatusUnauthorized || metadata != w.app+"/.well-known/oauth-protected-resource/mcp" {
		w.t.Fatalf("%d, metadata at %q", status, metadata)
	}
	resource := w.getJSON(metadata)
	if resource["resource"] != w.app+"/mcp" || fmt.Sprint(resource["authorization_servers"]) != "["+w.app+"]" {
		w.t.Fatalf("resource metadata: %v", resource)
	}
	server := w.getJSON(w.app + "/.well-known/oauth-authorization-server")
	if server["issuer"] != w.app || server["authorization_response_iss_parameter_supported"] != true ||
		server["client_id_metadata_document_supported"] != true || fmt.Sprint(server["code_challenge_methods_supported"]) != "[S256]" {
		w.t.Fatalf("server metadata: %v", server)
	}
	for name, to := range map[string]*string{"authorization_endpoint": &w.authorize, "token_endpoint": &w.token, "revocation_endpoint": &w.revoke} {
		*to, _ = server[name].(string)
		if !strings.HasPrefix(*to, w.app+"/") {
			w.t.Fatalf("%s is %q", name, *to)
		}
	}
}

func TestTheWholeWay(t *testing.T) {
	w := newWorld(t, nil)
	p := w.signIn("pat@example.com")
	verifier := xoauth2.GenerateVerifier()
	_, q := p.answer(w.ask(verifier), "allow", "Claude on my laptop")
	first := w.redeem(q.Get("code"), verifier)
	if first.Status != http.StatusOK || first.Expires < 890 || first.Expires > 900 {
		t.Fatalf("token: %d %s, lives %d seconds", first.Status, first.Error, first.Expires)
	}
	c, err := w.oauth.Check(t.Context(), first.Access)
	if err != nil || c.Name != "Claude on my laptop" || c.ClientName != "Test <i>Client" || c.User.Email != "pat@example.com" {
		t.Fatalf("connection %+v, %v", c, err)
	}
	if !w.works(first.Access) {
		t.Fatal("the new token does not work")
	}

	second := w.refresh(first.Refresh)
	after, err := w.oauth.Check(t.Context(), second.Access)
	if err != nil || after.ID != c.ID {
		t.Fatalf("after a refresh the connection is %q, want %q (%v)", after.ID, c.ID, err)
	}
	if w.works(first.Access) {
		t.Error("the token from before the refresh still works")
	}

	w.noSecretsIn("database", w.stored(), "Claude on my laptop", p.secrets)

	// Signing out in the client ends everything, also what is still valid.
	if got := w.post(w.revoke, url.Values{"token": {second.Refresh}, "client_id": {w.clientID}}); got.Status != http.StatusOK {
		t.Fatalf("revocation: %d %s", got.Status, got.Error)
	}
	if w.works(second.Access) || w.refresh(second.Refresh).Error != "invalid_grant" {
		t.Error("access goes on after the client signed out")
	}
	w.noSecretsIn("log", w.log.String(), "AI client let in", p.secrets)
}

// twoAtOnce sends form twice. Neither request can use the token up before the other one is there,
// because the test holds the lock on its row until both wait: one for the token, and the other one
// for the connection.
func (w *world) twoAtOnce(form url.Values) [2]tokens {
	w.t.Helper()
	ctx := w.t.Context()
	token := form.Get("refresh_token") + form.Get("code")
	var got [2]tokens
	var wg sync.WaitGroup
	err := store.New(w.pool).InTenant(ctx, strings.Split(token, "_")[2], func(tx pgx.Tx) error {
		hash := sha256.Sum256([]byte(token))
		if tag, err := tx.Exec(ctx, `SELECT 1 FROM ai_tokens WHERE token_hash = $1 FOR UPDATE`, hash[:]); err != nil || tag.RowsAffected() != 1 {
			return fmt.Errorf("lock %d rows: %w", tag.RowsAffected(), err)
		}
		for i := range got {
			wg.Go(func() {
				res, err := http.PostForm(w.token, form)
				if err != nil {
					return
				}
				defer res.Body.Close()
				_ = json.NewDecoder(res.Body).Decode(&got[i])
				got[i].Status = res.StatusCode
			})
		}
		for range 500 {
			// Without this Postgres shows the same list for the rest of the transaction.
			if _, err := tx.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
				return err
			}
			var waiting int
			err := tx.QueryRow(ctx, `
				WITH first AS (SELECT pid FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))
				SELECT count(*) FROM pg_stat_activity a WHERE pid IN (SELECT pid FROM first)
				    OR EXISTS (SELECT 1 FROM first f WHERE f.pid = ANY(pg_blocking_pids(a.pid)))`).Scan(&waiting)
			if err != nil || waiting == 2 {
				return err
			}
			time.Sleep(10 * time.Millisecond)
		}
		return errors.New("the two requests never waited for the same token")
	})
	wg.Wait()
	if err != nil {
		w.t.Fatal(err)
	}
	return got
}

func TestTokensThatAreRefused(t *testing.T) {
	w := newWorld(t, nil)
	// A stranger with a made-up token can't make the server visit a website.
	stranger := "_00000000-0000-4000-8000-000000000000_" + strings.Repeat("A", 52)
	if got := w.refresh("besfort_refresh" + stranger); got.Error != "invalid_grant" {
		t.Errorf("a made-up refresh token: %d %s", got.Status, got.Error)
	}
	if got := w.post(w.revoke, url.Values{"token": {"besfort_access" + stranger}, "client_id": {w.clientID}}); got.Status != http.StatusOK {
		t.Errorf("signing out with a token nobody knows: %d %s", got.Status, got.Error)
	}
	if n := w.visits.Load(); n > 0 {
		t.Errorf("made-up tokens led to %d visits", n)
	}

	p := w.signIn("pat@example.com")
	verifier := xoauth2.GenerateVerifier()
	code := func() string {
		verifier = xoauth2.GenerateVerifier()
		_, q := p.answer(w.ask(verifier), "allow", "")
		return q.Get("code")
	}

	if got := w.redeem(code(), xoauth2.GenerateVerifier()); got.Error != "invalid_grant" {
		t.Errorf("wrong verifier: %d %s", got.Status, got.Error)
	}
	if got := w.post(w.token, url.Values{"grant_type": {"authorization_code"}, "code": {code()}, "code_verifier": {verifier}, "client_id": {"https://other.example/client.json"}}); got.Error != "invalid_client" {
		t.Errorf("code of another client: %d %s", got.Status, got.Error)
	}

	c := code()
	first := w.redeem(c, verifier)
	if !w.works(first.Access) {
		t.Fatal("the token does not work")
	}
	if got := w.redeem(c, verifier); got.Error != "invalid_grant" || w.works(first.Access) {
		t.Errorf("a code used twice: %d %s, or its connection goes on", got.Status, got.Error)
	}

	first = p.connect("")
	if got := w.post(w.token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}, "client_id": {w.clientID}, "more": {strings.Repeat("x", 20<<10)}}); got.Error != "invalid_request" {
		t.Errorf("a very long form: %d %s", got.Status, got.Error)
	}
	second := w.refresh(first.Refresh)
	if got := w.refresh(first.Refresh); got.Error != "invalid_grant" || w.works(second.Access) || w.refresh(second.Refresh).Error != "invalid_grant" {
		t.Errorf("a refresh token used twice: %d %s, or its connection goes on", got.Status, got.Error)
	}

	// Two at the same time: at most one gets tokens, and the connection ends.
	first = p.connect("")
	c = code()
	for what, form := range map[string]url.Values{
		"refresh token": {"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}, "client_id": {w.clientID}},
		"code":          {"grant_type": {"authorization_code"}, "code": {c}, "code_verifier": {verifier}, "client_id": {w.clientID}, "redirect_uri": {returnTo}},
	} {
		got := w.twoAtOnce(form)
		if (got[0].Status == http.StatusOK) == (got[1].Status == http.StatusOK) {
			t.Errorf("a %s used twice at the same time: %d and %d", what, got[0].Status, got[1].Status)
		}
		for _, r := range got {
			if r.Access != "" && w.works(r.Access) {
				t.Errorf("a %s used twice at the same time leaves a working token", what)
			}
		}
	}

	// Time and place.
	first, c = p.connect(""), code()
	w.oauth.SetNow(func() time.Time { return time.Now().Add(61 * time.Second) })
	if got := w.redeem(c, verifier); got.Error != "invalid_grant" {
		t.Errorf("an expired code: %d %s", got.Status, got.Error)
	}
	w.oauth.SetNow(func() time.Time { return time.Now().Add(16 * time.Minute) })
	if w.works(first.Access) {
		t.Error("an access token works after 15 minutes")
	}
	// Refreshing doesn't make a connection last longer than 30 days.
	in := func(days int) { w.oauth.SetNow(func() time.Time { return time.Now().AddDate(0, 0, days) }) }
	in(20)
	second = w.refresh(first.Refresh)
	if !w.works(second.Access) {
		t.Errorf("after 20 days: %d %s", second.Status, second.Error)
	}
	in(31)
	if got := w.refresh(second.Refresh); got.Error != "invalid_grant" {
		t.Errorf("after 31 days: %d %s", got.Status, got.Error)
	}
	w.oauth.SetNow(time.Now)
	first = p.connect("")
	w.away.Store(true)
	if w.works(first.Access) || w.refresh(first.Refresh).Error != "invalid_grant" {
		t.Error("access goes on for an organization that may no longer sign in")
	}
	// Its clients can still sign out, and that holds when it may sign in again.
	w.away.Store(false)
	gone := p.connect("")
	w.away.Store(true)
	w.post(w.revoke, url.Values{"token": {gone.Refresh}, "client_id": {w.clientID}})
	w.away.Store(false)
	if w.works(gone.Access) || w.refresh(gone.Refresh).Error != "invalid_grant" {
		t.Error("signing out did nothing for an organization that may not sign in")
	}
	other, _ := url.Parse("https://other.example")
	elsewhere, err := oauth.New(t.Context(), other, store.New(w.pool), slog.New(slog.DiscardHandler), everybody, oauth2.NewSpecialUseAddressGuardedHTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := elsewhere.Check(t.Context(), first.Access); !errors.Is(err, oauth.ErrNoAccess) {
		t.Errorf("a token for another address: %v", err)
	}
	mine, err := w.oauth.Check(t.Context(), first.Access)
	if err != nil {
		t.Fatal(err)
	}
	here, err1 := w.oauth.Connections(t.Context(), mine.User)
	there, err2 := elsewhere.Connections(t.Context(), mine.User)
	if len(here) == 0 || len(there) != 0 || err1 != nil || err2 != nil {
		t.Errorf("connections in the list here: %d %v, and after the address changed: %d %v", len(here), err1, len(there), err2)
	}
	if !w.works(first.Access) || w.works(first.Refresh) {
		t.Error("the access token must work and the refresh token must not give access")
	}
}

func everybody(string, string) bool { return true }

// noDatabase fails at once, or stays silent until the caller gives up.
type noDatabase struct{ silent bool }

func (n noDatabase) InTenant(ctx context.Context, _ string, _ func(pgx.Tx) error) error {
	if n.silent {
		<-ctx.Done()
	}
	return errors.New("the database is away")
}

// Without the database a client learns to try again. It must not think that its access has ended.
func TestDatabaseAway(t *testing.T) {
	w := newWorld(t, nil)
	first := w.signIn("pat@example.com").connect("")
	here, _ := url.Parse(w.app)
	for _, db := range []noDatabase{{}, {silent: true}} {
		s, err := oauth.New(t.Context(), here, db, slog.New(slog.DiscardHandler), everybody, oauth2.NewSpecialUseAddressGuardedHTTPClient())
		if err != nil {
			t.Fatal(err)
		}
		s.SetLimit(50 * time.Millisecond)
		send := func(h http.Handler, form url.Values) *httptest.ResponseRecorder {
			// The server passes on its own limit for a page. This one is only for a test that hangs.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Authorization", "Bearer "+first.Access)
			res := httptest.NewRecorder()
			h.ServeHTTP(res, r)
			return res
		}
		began := time.Now()
		if res := send(s.Protect(http.NotFoundHandler()), nil); res.Code != http.StatusServiceUnavailable || res.Header().Get("WWW-Authenticate") != "" || time.Since(began) > 2*time.Second {
			t.Errorf("the MCP address: %d %v after %s", res.Code, res.Header(), time.Since(began))
		}
		if db.silent {
			continue // for the rest see TestAIClientsDoNotWaitForeverForTheDatabase in internal/server
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}, "client_id": {w.clientID}}
		if res := send(http.HandlerFunc(s.Token), form); res.Code != http.StatusServiceUnavailable || !strings.Contains(res.Body.String(), `"temporarily_unavailable"`) {
			t.Errorf("a new token: %d %s", res.Code, res.Body)
		}
		if res := send(http.HandlerFunc(s.Revoke), url.Values{"token": {first.Refresh}, "client_id": {w.clientID}}); res.Code != http.StatusServiceUnavailable {
			t.Errorf("signing out: %d %s", res.Code, res.Body)
		}
	}
	if !w.works(first.Access) {
		t.Error("the connection did not survive")
	}
	if first = w.refresh(first.Refresh); first.Status != http.StatusOK {
		t.Errorf("the refresh token did not survive: %d %s", first.Status, first.Error)
	}
	// A server that never read the client's website, and can't, still lets the client sign out.
	s, err := oauth.New(t.Context(), here, store.New(w.pool), slog.New(slog.DiscardHandler), everybody, oauth2.NewSpecialUseAddressGuardedHTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"token": {first.Refresh}, "client_id": {w.clientID}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	if s.Revoke(res, r); res.Code != http.StatusOK || w.works(first.Access) {
		t.Errorf("signing out while the client's website is away: %d, or access goes on", res.Code)
	}
}

func TestConnectionsAreSeparate(t *testing.T) {
	w := newWorld(t, nil)
	pat, sam := w.signIn("pat@example.com"), w.signIn("sam@other.example")
	laptop, desk, others := pat.connect("laptop"), pat.connect("desk"), sam.connect("")

	// A token that names another organization is found nowhere.
	a, b := w.tenants()[0], w.tenants()[1]
	if w.works(strings.Replace(laptop.Access, a, b, 1)) || w.refresh(strings.Replace(laptop.Refresh, a, b, 1)).Error != "invalid_grant" {
		t.Error("a token works in another organization")
	}
	for i, want := range []int{2, 1} {
		err := store.New(w.pool).InTenant(context.Background(), w.tenants()[i], func(tx pgx.Tx) error {
			var n int
			err := tx.QueryRow(t.Context(), `SELECT count(DISTINCT c.id) FROM ai_connections c JOIN ai_tokens t ON t.connection_id = c.id`).Scan(&n)
			if n != want {
				t.Errorf("organization %d sees %d connections, want %d", i, n, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	w.post(w.revoke, url.Values{"token": {laptop.Access}, "client_id": {w.clientID}})
	if w.works(laptop.Access) || !w.works(desk.Access) || !w.works(others.Access) {
		t.Error("removing one connection must end that one and no other")
	}

	// Whoever was removed is out, even if a connection of theirs is left.
	if err := store.New(w.pool).InTenant(t.Context(), a, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE users SET removed_at = now()`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w.works(desk.Access) || w.refresh(desk.Refresh).Error != "invalid_grant" || !w.works(others.Access) {
		t.Error("the client of a removed person still gets in, or another organization's is out")
	}
}
