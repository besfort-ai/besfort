package oauth_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	xoauth2 "golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/server"
	"github.com/besfort-ai/besfort/internal/store"
)

// world is the real server with a real database, and the website of an AI client.
type world struct {
	t        *testing.T
	pool     *pgxpool.Pool
	owner    *pgxpool.Pool // with the role that owns the tables
	app      string        // address of the server
	oauth    *oauth.Server
	clientID string
	site     *http.ServeMux // the website of the client
	log      *lockedBuffer
	secrets  []string     // every code and token there was
	visits   atomic.Int32 // connections to the website of the client
	away     atomic.Bool  // the organizations may no longer sign in
	look     atomic.Value // a func: is the connection of the last call still there

	authorize, token, revoke string // addresses, as the server tells them
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// String is what was logged so far. Something may still write to it, such as the end of a connection.
func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

const returnTo = "http://localhost:5123/callback"

type starter func(context.Context, *url.URL, oauth.Database, *slog.Logger) (*oauth.Server, error)

// newWorld builds it. start is nil for a server that may reach the test's own website.
func newWorld(t *testing.T, start starter) *world {
	t.Helper()
	pool, owner := dbtest.Pools(t)
	w := &world{t: t, pool: pool, owner: owner, site: http.NewServeMux(), log: &lockedBuffer{}}

	site := httptest.NewUnstartedServer(w.site)
	site.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	site.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			w.visits.Add(1)
		}
	}
	site.StartTLS()
	t.Cleanup(site.Close)
	w.clientID = site.URL + "/client.json"
	w.site.HandleFunc("/client.json", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		// The same form as the public description of Claude Code.
		fmt.Fprintf(rw, `{"client_id":%q,"client_name":"Test\u202e <i>Client","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],
			"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`, w.clientID)
	})
	if start == nil {
		documents := oauth2.NewSpecialUseAddressGuardedHTTPClient(oauth2.WithSpecialUseAddressGuardAllowLoopback(netip.MustParseAddr("127.0.0.1")))
		documents.HTTPClient.Transport.(*http.Transport).TLSClientConfig = site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		start = func(ctx context.Context, public *url.URL, db oauth.Database, log *slog.Logger) (*oauth.Server, error) {
			return oauth.New(ctx, public, db, log, w.allowed, documents)
		}
	}

	app := httptest.NewUnstartedServer(nil)
	t.Cleanup(app.Close)
	w.app = "http://" + app.Listener.Addr().String()
	public, _ := url.Parse(w.app)
	log := slog.New(slog.NewTextHandler(w.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	st := store.New(w.pool)
	var err error
	if w.oauth, err = start(t.Context(), public, st, log); err != nil {
		t.Fatal(err)
	}
	trail := audit.New(st)
	hub, err := relays.New(t.Context(), st, trail, w.app, log)
	if err != nil {
		t.Fatal(err)
	}
	front := config.Proxies{Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}} // so a test can say who the visitor is
	srv, err := server.New(config.Config{Stage: config.StageLocal, PublicURL: public, DevSignIn: true, Proxies: front}, st, trail, log, "test", &auth.Dev{})
	if err != nil {
		t.Fatal(err)
	}
	srv.WithRelays(hub).WithAIAccess(watched{gateway.New(hub, trail, st, log, "test"), w}).WithPeople(people.New(st, trail)).WithNames(names.New(st, trail)).ConnectClients(w.oauth)
	app.Config.Handler = srv.Handler()
	app.Start()
	w.discover()
	return w
}

// watched remembers who called last, and how the server looks whether their connection is there.
type watched struct {
	*gateway.Gateway
	w *world
}

func (g watched) Handler(who func(context.Context) (gateway.Caller, bool), connected gateway.Connected) http.Handler {
	return g.Gateway.Handler(who, func(ctx context.Context, c gateway.Caller) (gateway.Access, bool, error) {
		look := func(ctx context.Context) (bool, error) {
			_, there, err := connected(ctx, c)
			return there, err
		}
		g.w.look.Store(look)
		return connected(ctx, c)
	})
}

func (w *world) allowed(idp, tid string) bool { return idp == "dev" && tid != "" && !w.away.Load() }

// person is a browser. It stops at the return address of a client, where nothing listens.
type person struct {
	*world
	http *http.Client
}

func (w *world) signIn(email string) *person {
	w.t.Helper()
	jar, _ := cookiejar.New(nil)
	p := &person{w, &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if !strings.HasPrefix(r.URL.String(), w.app) {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
	w.finishSignIn(p, w.app+"/signin", email)
	return p
}

// finishSignIn fills in the sign-in that begins at address and returns the last page.
func (w *world) finishSignIn(p *person, address, email string) string {
	w.t.Helper()
	next := ""
	if u, _ := url.Parse(address); u.Query().Has("next") {
		next = u.Query().Get("next")
	}
	res, err := p.http.PostForm(w.app+"/signin/dev", url.Values{"next": {next}})
	if err != nil {
		w.t.Fatal(err)
	}
	res.Body.Close()
	q := res.Request.URL.Query()
	name, _, _ := strings.Cut(email, "@")
	res, err = p.http.PostForm(w.app+"/dev/signin", url.Values{"state": q["state"], "nonce": q["nonce"], "email": {email}, "name": {name}})
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// ask is what a client asks for, with everything right.
func (w *world) ask(verifier string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {w.clientID}, "redirect_uri": {returnTo}, "state": {"state-of-the-client"},
		"code_challenge": {xoauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {w.app + "/mcp"},
	}
}

func (p *person) answer(ask url.Values, answer, name string) (int, url.Values) {
	p.t.Helper()
	res, err := p.http.PostForm(p.authorize+"?"+ask.Encode(), url.Values{"answer": {answer}, "name": {name}, "which": {"all"}})
	if err != nil {
		p.t.Fatal(err)
	}
	res.Body.Close()
	to, err := res.Location()
	if err != nil {
		return res.StatusCode, nil
	}
	if !strings.HasPrefix(to.String(), returnTo+"?") {
		p.t.Fatalf("the answer goes to %s", to.Host)
	}
	if code := to.Query().Get("code"); code != "" {
		p.secrets = append(p.secrets, code)
	}
	return res.StatusCode, to.Query()
}

// Somebody who isn't signed in signs in first, sees who asks, and sends the client its code.
func TestPersonLetsAClientIn(t *testing.T) {
	w := newWorld(t, nil)
	ask := w.ask(xoauth2.GenerateVerifier())
	jar, _ := cookiejar.New(nil)
	p := &person{w, &http.Client{Jar: jar, CheckRedirect: w.signIn("other@example.com").http.CheckRedirect}}
	res, err := p.http.Get(w.authorize + "?" + ask.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Request.URL.Path != "/signin" {
		t.Fatalf("not signed in, but sees %s", res.Request.URL.Path)
	}
	page := w.finishSignIn(p, res.Request.URL.String(), "pat@example.com")
	site, _ := url.Parse(w.clientID)
	for _, want := range []string{"Let Test &lt;i&gt;Client in?", site.Host, "http://localhost:5123", "Allow it only if you started this yourself"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}

	_, q := p.answer(ask, "allow", " Claude on\nmy laptop ")
	if q.Get("state") != "state-of-the-client" || q.Get("iss") != w.app || q.Get("code") == "" {
		t.Fatalf("answer has state %q, iss %q, a code: %v", q.Get("state"), q.Get("iss"), q.Has("code"))
	}
	w.noSecretsIn("database", w.stored(), "Claude on my laptop", p.secrets)
	w.noSecretsIn("log", w.log.String(), "AI client let in", p.secrets)

	// Going back and answering again makes no second code.
	if status, q := p.answer(ask, "allow", ""); status != http.StatusBadRequest || q != nil {
		t.Errorf("a request answered twice: %d, goes back to the client: %v", status, q != nil)
	}
}

// stored is everything the database holds about connections.
func (w *world) stored() (rows string) {
	w.t.Helper()
	for _, tenant := range w.tenants() {
		err := store.New(w.pool).InTenant(w.t.Context(), tenant, func(tx pgx.Tx) error {
			var some string
			err := tx.QueryRow(w.t.Context(), `
				SELECT concat((SELECT string_agg(t::text, ' ') FROM ai_tokens t), (SELECT string_agg(c::text, ' ') FROM ai_connections c),
				              (SELECT string_agg(h::text, ' ') FROM ai_challenges h))`).Scan(&some)
			rows += some
			return err
		})
		if err != nil {
			w.t.Fatal(err)
		}
	}
	return rows
}

// noSecretsIn looks for every code and token in a text. The text must contain has, so that an
// empty one doesn't pass.
func (w *world) noSecretsIn(place, text, has string, secrets []string) {
	w.t.Helper()
	if !strings.Contains(text, has) || len(secrets) == 0 {
		w.t.Fatalf("the %s has no %q, or there are %d codes and tokens to look for", place, has, len(secrets))
	}
	for _, s := range secrets {
		end := s[len(s)-20:]
		if strings.Contains(text, end) || strings.Contains(text, hex.EncodeToString([]byte(end))) { // Postgres shows bytes in hex
			w.t.Errorf("a code or token is in the %s", place)
		}
	}
}

func (w *world) tenants() (ids []string) {
	list, err := store.New(w.pool).Tenants(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	for _, t := range list {
		ids = append(ids, t.ID)
	}
	return ids
}

func TestRequestsThatAreRefused(t *testing.T) {
	w := newWorld(t, nil)
	p := w.signIn("pat@example.com")
	// A client that signs its request, with a correct signature. What it signs goes before what is in the link.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signs := strings.Replace(w.clientID, "/client.json", "/signs.json", 1)
	w.site.HandleFunc("/signs.json", func(rw http.ResponseWriter, _ *http.Request) {
		keys, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "ES256", Use: "sig"}}})
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `{"client_id":%q,"client_name":"Signs","redirect_uris":["http://localhost/callback"],"grant_types":["authorization_code"],
			"response_types":["code"],"token_endpoint_auth_method":"none","request_object_signing_alg":"ES256","jwks":%s}`, signs, keys)
	})
	signed := func(q url.Values) {
		q.Set("client_id", signs)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			t.Fatal(err)
		}
		claims := map[string]any{"iss": signs, "aud": w.app, "exp": time.Now().Add(time.Minute).Unix(), "response_mode": "form_post", "scope": "read"}
		for name := range q {
			claims[name] = q.Get(name)
		}
		text, _ := json.Marshal(claims)
		object, err := signer.Sign(text)
		if err != nil {
			t.Fatal(err)
		}
		request, _ := object.CompactSerialize()
		q.Set("request", request)
	}
	for name, change := range map[string]func(url.Values){
		"no PKCE":                      func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") },
		"PKCE that shows the verifier": func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"another return address":       func(q url.Values) { q.Set("redirect_uri", "https://attacker.example/callback") },
		"another local return path":    func(q url.Values) { q.Set("redirect_uri", "http://localhost:5123/other") },
		"a token in the answer":        func(q url.Values) { q.Set("response_type", "token") },
		"an answer as a page":          func(q url.Values) { q.Set("response_mode", "form_post") },
		"an answer as a page, signed":  signed,
		"another server":               func(q url.Values) { q.Set("resource", "https://other.example/mcp") },
		"another server too":           func(q url.Values) { q.Add("resource", "https://other.example/mcp") },
		"no server":                    func(q url.Values) { q.Del("resource") },
		"a client without a document":  func(q url.Values) { q.Set("client_id", "some-client") },
	} {
		t.Run(name, func(t *testing.T) {
			ask := w.ask(xoauth2.GenerateVerifier())
			change(ask)
			res, err := p.http.Get(w.authorize + "?" + ask.Encode())
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			status, q := p.answer(ask, "allow", "x")
			if res.StatusCode != http.StatusBadRequest || status != http.StatusBadRequest || q != nil {
				t.Errorf("page %d, answer %d, goes back to the client: %v", res.StatusCode, status, q != nil)
			}
		})
	}
	long := w.ask(xoauth2.GenerateVerifier())
	long.Set("state", strings.Repeat("x", 5000)) // signing in on the way would lose it
	res, err := http.Get(w.authorize + "?" + long.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a link that is too long: %d", res.StatusCode)
	}
	if _, q := p.answer(w.ask(xoauth2.GenerateVerifier()), "refuse", ""); q.Get("error") != "access_denied" || q.Get("iss") != w.app || q.Has("code") {
		t.Errorf("after the person refused the client gets error %q, iss %q, a code: %v", q.Get("error"), q.Get("iss"), q.Has("code"))
	}
}

// The page says who can do something about it.
func TestWhyADescriptionIsNoUse(t *testing.T) {
	w := newWorld(t, nil)
	w.site.HandleFunc("/away.json", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusServiceUnavailable) })
	p := w.signIn("pat@example.com")
	for id, want := range map[string]string{
		strings.Replace(w.clientID, "/client.json", "/away.json", 1): "Besfort cannot read the description of this AI client. Try again in a minute. If it happens again, tell whoever runs the server.",
		"some-client": "Besfort cannot use the description of this AI client. Update the AI client, or use another one.",
	} {
		ask := w.ask(xoauth2.GenerateVerifier())
		ask.Set("client_id", id)
		res, err := p.http.Get(w.authorize + "?" + ask.Encode())
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), want) {
			t.Errorf("%s: %d, the page does not say %q", id, res.StatusCode, want)
		}
	}
}

// The description of a client is at an address that a stranger chooses.
func TestDescriptionsCannotReachInside(t *testing.T) {
	t.Run("internal addresses", func(t *testing.T) {
		w := newWorld(t, func(ctx context.Context, public *url.URL, db oauth.Database, log *slog.Logger) (*oauth.Server, error) {
			return oauth.New(ctx, public, db, log, everybody, nil)
		})
		p := w.signIn("pat@example.com")
		site, _ := url.Parse(w.clientID)
		for _, id := range []string{
			"https://127.0.0.1:" + site.Port() + "/x.json",
			"https://localhost:" + site.Port() + "/x.json", // a name that leads inside
			"https://[::1]:" + site.Port() + "/x.json",
			"https://[::ffff:127.0.0.1]:" + site.Port() + "/x.json",
			"https://169.254.169.254/metadata/instance",
			"http://127.0.0.1:" + site.Port() + "/x.json",
		} {
			ask := w.ask(xoauth2.GenerateVerifier())
			ask.Set("client_id", id)
			if status, _ := p.answer(ask, "allow", ""); status != http.StatusBadRequest || w.visits.Load() > 0 {
				t.Errorf("%s: %d, connections inside: %d", id, status, w.visits.Load())
			}
		}
	})
	t.Run("redirect, size and time", func(t *testing.T) {
		w := newWorld(t, nil)
		redirected := false
		w.site.HandleFunc("/inside", func(http.ResponseWriter, *http.Request) { redirected = true })
		w.site.Handle("/redirect.json", http.RedirectHandler("/inside", http.StatusFound))
		w.site.HandleFunc("/large.json", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			site, _ := url.Parse(w.clientID)
			fmt.Fprintf(rw, `{"client_id":"https://%s/large.json","client_name":"x","redirect_uris":["http://localhost/callback"],"filler":"%s"}`, site.Host, strings.Repeat("x", 6<<10))
		})
		w.site.HandleFunc("/slow.json", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		p := w.signIn("pat@example.com")
		for _, path := range []string{"/redirect.json", "/large.json", "/slow.json"} {
			ask := w.ask(xoauth2.GenerateVerifier())
			ask.Set("client_id", strings.Replace(w.clientID, "/client.json", path, 1))
			began := time.Now()
			if status, _ := p.answer(ask, "allow", ""); status != http.StatusBadRequest || redirected || time.Since(began) > 8*time.Second {
				t.Errorf("%s: %d after %s, redirected: %v", path, status, time.Since(began), redirected)
			}
		}
	})
}

// The page shows where a client comes from and where the answer goes. Both must be readable.
func TestNoFalseWebsiteNames(t *testing.T) {
	w := newWorld(t, func(ctx context.Context, public *url.URL, db oauth.Database, log *slog.Logger) (*oauth.Server, error) {
		documents := retryablehttp.NewClient()
		documents.HTTPClient.Transport = everyWebsite{}
		return oauth.New(ctx, public, db, log, everybody, documents)
	})
	p := w.signIn("pat@example.com")
	for _, c := range []struct {
		client, returnTo string
		want             int
	}{
		{"https://app.example/client.json", "https://app.example/callback", http.StatusOK},
		{"https://xn--bcher-kva.example/client.json", "https://xn--bcher-kva.example/callback", http.StatusOK},
		{"https://%D0%B0pp.example/client.json", "https://app.example/callback", http.StatusBadRequest},
		{"https://app.example%E2%81%84x.example/client.json", "https://app.example/callback", http.StatusBadRequest},
		{"https://app%E2%80%AE.example/client.json", "https://app.example/callback", http.StatusBadRequest},
		{"https://app.example/client.json", "https://%D0%B0pp.example/callback", http.StatusBadRequest},
		{"https://aIways.example/client.json", "https://app.example/callback", http.StatusBadRequest}, // a capital i
		{"https://app.example/client.json", "https://aIways.example/callback", http.StatusBadRequest},
	} {
		ask := w.ask(xoauth2.GenerateVerifier())
		ask.Set("client_id", c.client)
		ask.Set("redirect_uri", c.returnTo)
		res, err := p.http.Get(w.authorize + "?" + ask.Encode())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("%s with the answer to %s: %d, want %d", c.client, c.returnTo, res.StatusCode, c.want)
		}
	}
}

// Of all ASCII characters only those that browsers show in a host are fine.
func TestReadable(t *testing.T) {
	for c := range rune(128) {
		if got, want := oauth.Readable("a"+string(c)+"b.example"), strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-", c); got != want {
			t.Errorf("%q: %v, want %v", c, got, want)
		}
	}
}

// everyWebsite answers for every address with a description that allows all return addresses above.
type everyWebsite struct{}

func (everyWebsite) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(rec, `{"client_id":%q,"client_name":"App","grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none",
		"redirect_uris":["https://app.example/callback","https://xn--bcher-kva.example/callback","https://%%D0%%B0pp.example/callback","https://aIways.example/callback"]}`, r.URL.String())
	return rec.Result(), nil
}

func TestAnotherWebsiteCannotAnswer(t *testing.T) {
	w := newWorld(t, nil)
	p := w.signIn("pat@example.com")
	ask := w.ask(xoauth2.GenerateVerifier())
	res, err := p.http.Get(w.authorize + "?" + ask.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	policy := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(policy, "frame-ancestors 'none'") || !strings.Contains(policy, "form-action 'self' http://localhost:5123;") {
		t.Errorf("policy of the page: %s", policy)
	}
	form := url.Values{"answer": {"allow"}}
	for header, value := range map[string]string{"Origin": "https://attacker.example", "Sec-Fetch-Site": "cross-site"} {
		r, _ := http.NewRequest(http.MethodPost, w.authorize+"?"+ask.Encode(), strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set(header, value)
		res, err := p.http.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %s gets %d", header, value, res.StatusCode)
		}
	}
	// Somebody who is signed out signs in and comes back to the same question.
	stranger := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err = stranger.PostForm(w.authorize+"?"+ask.Encode(), form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if to, _ := res.Location(); res.StatusCode != http.StatusSeeOther || to.Path != "/signin" || to.Query().Get("next") != "/oauth/authorize?"+ask.Encode() {
		t.Errorf("somebody who isn't signed in gets %d and %v", res.StatusCode, to)
	}
}
