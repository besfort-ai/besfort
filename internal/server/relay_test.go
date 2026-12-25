package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/store"
)

const publicAddress = "https://besfort.example.com"

// startRelays runs p's server with relays, at the same address every time. stop ends it.
func (p *portal) startRelays(t *testing.T) (hub *relays.Hub, stop func()) {
	t.Helper()
	address := "127.0.0.1:0"
	if strings.HasPrefix(p.url, "http://127.0.0.1:") && p.srv.relays != nil {
		address = strings.TrimPrefix(p.url, "http://")
	}
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	p.url = "http://" + ln.Addr().String()
	public, _ := url.Parse(p.url)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	if hub, err = relays.New(ctx, p.st, p.trail.Log, p.url, log); err != nil {
		t.Fatal(err)
	}
	if p.srv, err = New(config.Config{Stage: config.StageLocal, PublicURL: public, DevSignIn: true}, p.st, p.trail, log, "test"); err != nil {
		t.Fatal(err)
	}
	// AI clients get the address from the settings, which isn't the one the tests ask.
	settings, _ := url.Parse(publicAddress)
	clients, err := oauth.New(ctx, settings, p.st, log, func(string, string) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.srv.WithRelays(hub).WithAIAccess(gateway.New(hub, p.trail, p.st, log, "test")).WithPeople(people.New(p.st, p.trail.Log)).WithFindings(findings.New(p.st, p.trail.Log)).WithNames(names.New(p.st, p.trail.Log)).ConnectClients(clients)
	ts := httptest.NewUnstartedServer(p.srv.Handler())
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.Config.WriteTimeout = 2 * time.Second // like the real server, shorter than a call may take
	ts.Start()
	var stopped atomic.Bool
	stop = func() {
		if !stopped.Swap(true) {
			cancel()
			ts.Close()
		}
	}
	t.Cleanup(stop)
	return hub, stop
}

func (p *portal) post(t *testing.T, u store.User, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", p.url+path, nil)
	req.AddCookie(p.cookies[u.ID])
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, body(t, r)
}

var connectLine = regexp.MustCompile(`<code id="connect-line">besfort connect (\S+) (\S+)</code>`)

// code clicks "Connect a relay" and returns the code from the line on the page.
func (p *portal) code(t *testing.T, u store.User) string {
	t.Helper()
	status, page := p.post(t, u, "/relay/code")
	m := connectLine.FindStringSubmatch(html.UnescapeString(page))
	if status != 200 || m == nil || m[1] != p.url {
		t.Fatalf("no line to run: %d %s", status, page)
	}
	return m[2]
}

// relay connects a relay with a code. ended gets the reason when it gives up.
func (p *portal) relay(t *testing.T, code, name string) (ended chan error) {
	t.Helper()
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, code, name)
	if err != nil {
		t.Fatal(err)
	}
	return p.connect(t, id, key)
}

func (p *portal) connect(t *testing.T, id string, key ed25519.PrivateKey) (ended chan error) {
	ended = make(chan error, 1)
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1.2.3", Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}},
		Run: func(context.Context, link.Call) link.Result { return link.Result{} }}
	go func() { ended <- r.Connect(t.Context()) }()
	return ended
}

// shows waits until the page of u shows want.
func (p *portal) shows(t *testing.T, u store.User, want string) {
	t.Helper()
	var page string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, page = p.get(t, &u, "/relay"); strings.Contains(page, want) {
			return
		}
	}
	t.Fatalf("the page does not show %q: %s", want, page)
}

func wantEnd(t *testing.T, ended chan error, want error) {
	t.Helper()
	select {
	case err := <-ended:
		if !errors.Is(err, want) {
			t.Fatalf("the relay stopped with %v, want %v", err, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the relay still runs, want %v", want)
	}
}

const connected, notConnected, noRelay = ">Connected<", ">Not connected<", "No relay is connected"

func TestConnectReplaceAndDisconnectARelay(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	p.shows(t, p.alice, noRelay)
	p.shows(t, p.alice, "Install the relay on your network")
	code := p.code(t, p.alice)
	// The open page asks again and again, and loads anew when the code was used.
	asks := func() (int, string) {
		req, _ := http.NewRequest("GET", p.url+"/relay", nil)
		req.AddCookie(p.cookies[p.alice.ID])
		req.Header.Set("HX-Request", "true")
		r, err := client(t, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if page := body(t, r); r.StatusCode == http.StatusOK && !strings.Contains(page, `hx-trigger="every 3s"`) {
			t.Errorf("the page stops asking: %s", page)
		}
		return r.StatusCode, r.Header.Get("HX-Redirect")
	}
	if status, to := asks(); status != http.StatusOK || to != "" {
		t.Errorf("while the code waits: %d %q", status, to)
	}
	first := p.relay(t, code, "office")
	p.shows(t, p.alice, connected)
	if status, to := asks(); status != http.StatusNoContent || to != "/relay" {
		t.Errorf("after the relay connected: %d %q", status, to)
	}
	if _, page := p.get(t, &p.alice, "/relay"); !strings.Contains(page, "office") || !strings.Contains(page, "v1.2.3") {
		t.Errorf("name or version is missing: %s", page)
	}
	// Another organization sees nothing of it, and disconnecting there changes nothing here.
	if _, page := p.get(t, &p.carol, "/relay"); !strings.Contains(page, noRelay) || strings.Contains(page, "office") {
		t.Errorf("globex sees acme's relay: %s", page)
	}
	if status, _ := p.post(t, p.carol, "/relay/disconnect"); status != http.StatusSeeOther {
		t.Errorf("disconnecting nothing: %d", status)
	}
	p.shows(t, p.alice, connected)

	// The old one goes as soon as the code is used, even if the new one never connects.
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "data center")
	if err != nil {
		t.Fatal(err)
	}
	wantEnd(t, first, link.ErrUnknownRelay)
	second := p.connect(t, id, key)
	p.shows(t, p.alice, "data center")
	p.shows(t, p.alice, connected)

	if status, _ := p.post(t, p.alice, "/relay/disconnect"); status != http.StatusSeeOther {
		t.Errorf("disconnect: %d", status)
	}
	wantEnd(t, second, link.ErrUnknownRelay)
	p.shows(t, p.alice, noRelay)
}

func TestACodeWorksOnceForOneOrganization(t *testing.T) {
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	enroll := func(code string) error {
		_, _, err := link.Enroll(t.Context(), p.url, link.Network{}, code, "office")
		return err
	}
	refused := func(what, code string) {
		t.Helper()
		start := time.Now()
		if err := enroll(code); !errors.Is(err, link.ErrBadCode) {
			t.Errorf("%s: %v", what, err)
		}
		if took := time.Since(start); took < time.Second {
			t.Errorf("%s was refused after only %s", what, took)
		}
	}
	code := p.code(t, p.alice)
	if s, err := hub.Status(t.Context(), p.alice.TenantID); err != nil || time.Until(s.CodeUntil).Round(time.Minute) != 10*time.Minute {
		t.Errorf("the code works until %s: %v", s.CodeUntil, err)
	}
	results := make(chan error, 5)
	for range cap(results) {
		go func() { results <- enroll(code) }()
	}
	worked := 0
	for range cap(results) {
		if err := <-results; err == nil {
			worked++
		} else if !errors.Is(err, link.ErrBadCode) {
			t.Error(err)
		}
	}
	if worked != 1 {
		t.Errorf("%d relays connected with one code", worked)
	}
	refused("a used code", code)

	old := p.code(t, p.alice)
	code = p.code(t, p.alice)
	refused("a code with a newer one after it", old)
	refused("a code for another organization", p.carol.TenantID+strings.TrimPrefix(code, p.alice.TenantID))
	refused("something else", "' OR 1=1 --")
	p.past(t, p.alice, `UPDATE relay_codes SET expires_at = now()`)
	refused("an expired code", code)

	// A code that was not used yet must not bring a relay back after "Disconnect".
	code = p.code(t, p.alice)
	if err := hub.Disconnect(t.Context(), p.alice); err != nil {
		t.Fatal(err)
	}
	refused("a code from before the disconnect", code)
}

func TestARelayComesBackAfterARestart(t *testing.T) {
	p := newPortal(t)
	hub, stop := p.startRelays(t)
	p.relay(t, p.code(t, p.alice), "office")
	p.shows(t, p.alice, connected)
	stop()
	// Wait until the first server has written the end down, so what follows is a new connection.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if s, err := hub.Status(t.Context(), p.alice.TenantID); err != nil || time.Now().After(end) {
			t.Fatalf("the relay is still connected to a stopped server: %+v %v", s.Relay, err)
		} else if !s.Relay.Connected {
			break
		}
	}
	p.startRelays(t)
	p.shows(t, p.alice, connected)
	// A server that crashed writes nothing. Without news the page stops calling a relay connected.
	p.past(t, p.alice, `UPDATE relays SET last_seen_at = now() - interval '2 minutes'`)
	p.shows(t, p.alice, notConnected)

	// This relay was connected to a copy of the app that is gone, and did not come here yet.
	p.past(t, p.carol, `INSERT INTO relays (tenant_id, public_key, name, version, connection, last_seen_at)
		VALUES ('`+p.carol.TenantID+`', decode(repeat('00', 32), 'hex'), 'branch', '1', gen_random_uuid(), now())`)
	p.shows(t, p.carol, ">Connecting<")
	p.shows(t, p.carol, "for example because Besfort was just updated")
	p.shows(t, p.carol, `hx-trigger="every 3s"`) // the page changes by itself when the relay is there
}

// viewer signs in a second person of acme.
func (p *portal) viewer(t *testing.T) store.User {
	t.Helper()
	bob, err := p.st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "bob", Email: "b@acme", Name: "Bob", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := p.st.CreateSession(t.Context(), bob)
	if err != nil {
		t.Fatal(err)
	}
	p.cookies[bob.ID] = &http.Cookie{Name: "besfort_session", Value: token}
	return bob
}

func TestOnlyAnAdminConnectsARelay(t *testing.T) {
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	p.relay(t, p.code(t, p.alice), "office")
	p.shows(t, p.alice, connected)
	bob := p.viewer(t)
	p.shows(t, bob, connected)
	if _, page := p.get(t, &bob, "/relay"); strings.Contains(page, `action="/relay/`) {
		t.Error("a viewer sees buttons that do not work for them")
	}
	for _, path := range []string{"/relay/code", "/relay/disconnect"} {
		if status, _ := p.post(t, bob, path); status != http.StatusForbidden {
			t.Errorf("%s for a viewer: %d", path, status)
		}
	}
	if s, err := hub.Status(t.Context(), bob.TenantID); err != nil || s.Relay == nil || !s.CodeUntil.IsZero() {
		t.Errorf("a viewer changed something: %+v %v", s, err)
	}
	if status, _ := p.get(t, nil, "/relay"); status != http.StatusSeeOther {
		t.Errorf("without a sign-in: %d", status)
	}
	// Whoever clicks after the session ended comes back to the page, not to the button's address.
	for _, path := range []string{"/relay/code", "/relay/disconnect"} {
		r, err := client(t, false).Post(p.url+path, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if to := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || to != "/signin?next=%2Frelay" {
			t.Errorf("%s without a sign-in: %d %s", path, r.StatusCode, to)
		}
	}
}

func TestTheStartPageSaysWhatComesNext(t *testing.T) {
	const relay, ask, client, devices, away = ">Connect a relay</a>", "An admin has to connect one first.", ">Connect an AI client</a>", ">See the devices</a>", "The relay office is not connected"
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	wants := func(when, admin, viewer string) {
		t.Helper()
		for u, want := range map[*store.User]string{&p.alice: admin, &bob: viewer} {
			_, page := p.get(t, u, "/")
			for _, text := range []string{relay, ask, client, devices, away} {
				if strings.Contains(page, text) != (text == want) {
					t.Errorf("%s, the start page of the %s has %q: %v, want only %q", when, u.Role, text, text != want, want)
				}
			}
		}
	}
	wants("without a relay", relay, ask)
	p.relay(t, p.code(t, p.alice), "office")
	p.shows(t, p.alice, connected)
	wants("with a relay", client, client)

	_, page := p.get(t, &bob, "/clients")
	for id, want := range map[string]string{
		"claude-add":   "claude mcp add --transport http besfort " + publicAddress + "/mcp",
		"claude-login": "claude mcp login besfort",
	} {
		m := regexp.MustCompile(`<code id="` + id + `"[^>]*>(.*?)</code>`).FindStringSubmatch(page)
		if m == nil || html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[1], "")) != want {
			t.Errorf("the page shows %q, want %q", m, want)
		}
	}

	// A viewer sees only their own clients, an admin those of everybody.
	hasClient := func(u store.User, id string) {
		p.past(t, u, `INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource, connected_at)
			VALUES ('`+id+`', '`+u.TenantID+`', '`+u.ID+`', 'laptop', 'c', 'C', '`+publicAddress+`/mcp', now());
			INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at) VALUES ('`+id+`', '`+u.TenantID+`', '`+id+`', 'access', '{}', now() + interval '1 hour')`)
	}
	hasClient(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a11")
	wants("with a client of the admin", devices, client)
	hasClient(bob, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a12")
	wants("with a client of each", devices, devices)
	for _, u := range []*store.User{&p.alice, &bob} {
		if _, page := p.get(t, u, "/"); !strings.Contains(page, `<a href="/questions"`) {
			t.Errorf("the start page of the %s does not lead to the examples", u.Role)
		}
	}

	const works, waits = "and they cannot change them", "again when an admin resumes AI access"
	for _, u := range []*store.User{&p.alice, &bob} {
		if _, page := p.get(t, u, "/"); !strings.Contains(page, works) || strings.Contains(page, waits) {
			t.Errorf("the start page of the %s doesn't say that AI clients can read: %s", u.Role, page)
		}
		// This relay has not told its devices, so nobody knows whether all is well.
		if _, page := p.get(t, u, "/"); strings.Contains(page, "All is well") || strings.Contains(page, "no devices yet") {
			t.Errorf("the start page of the %s judges devices that it doesn't know: %s", u.Role, page)
		}
	}
	if status, _ := p.post(t, p.alice, "/relay/pause"); status != http.StatusSeeOther {
		t.Fatalf("pause: %d", status)
	}
	wants("while AI access is paused", devices, devices)
	for _, u := range []*store.User{&p.alice, &bob} {
		if _, page := p.get(t, u, "/"); strings.Contains(page, works) || !strings.Contains(page, waits) {
			t.Errorf("the start page of the %s says that AI clients can read while it is paused: %s", u.Role, page)
		}
	}
	if status, _ := p.post(t, p.alice, "/relay/resume"); status != http.StatusSeeOther {
		t.Fatalf("resume: %d", status)
	}
	p.past(t, p.alice, `UPDATE relays SET last_seen_at = now() - interval '2 minutes'`)
	wants("with a relay that is away", away, away)

	// The database still calls this relay connected, but it did not come to this copy of the app yet.
	hasClient(p.carol, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a13")
	p.past(t, p.carol, `INSERT INTO relays (tenant_id, public_key, name, version, connection, last_seen_at)
		VALUES ('`+p.carol.TenantID+`', decode(repeat('00', 32), 'hex'), 'branch', '1', gen_random_uuid(), now())`)
	if _, page := p.get(t, &p.carol, "/"); !strings.Contains(page, "The relay branch is not connected") || strings.Contains(page, works) || strings.Contains(page, devices) {
		t.Errorf("the start page while the relay is on its way: %s", page)
	}
}

// tooLate is Relays for somebody whose sign-in ends just before they get a code.
type tooLate struct{ Relays }

func (tooLate) NewCode(context.Context, store.User, string) (string, error) {
	return "", store.ErrNotFound
}

func TestNoCodeWithoutASignInLeadsToTheSignIn(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	p.srv.WithRelays(tooLate{p.srv.relays})
	req, _ := http.NewRequest("POST", p.url+"/relay/code", nil)
	req.AddCookie(p.cookies[p.alice.ID])
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if page, to := body(t, r), r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || to != "/signin?next=%2Frelay" || strings.Contains(page, "connect-line") {
		t.Errorf("%d to %q: %s", r.StatusCode, to, page)
	}
	// After the sign-in, the page says why there is no code.
	req, _ = http.NewRequest("GET", p.url+"/relay", nil)
	req.AddCookie(p.cookies[p.alice.ID])
	for _, c := range r.Cookies() {
		req.AddCookie(c)
	}
	if r, err = client(t, false).Do(req); err != nil {
		t.Fatal(err)
	}
	if page := body(t, r); r.StatusCode != http.StatusOK || !strings.Contains(page, "That did not go through, because you were signed out.") {
		t.Errorf("%d: %s", r.StatusCode, page)
	}
}

// The page says when there is a newer release of the relay than the one that is connected, and only then.
func TestAnOldRelay(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	bob := p.viewer(t)
	for _, c := range []struct {
		version string
		old     bool
	}{{"0.0.1", true}, {"v0.0.1", true}, {"commit 0123456789ab", false}, {"999.0.0", false}} {
		ctx, stop := context.WithCancel(t.Context())
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: c.version, Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }}
		go func() { _ = r.Connect(ctx) }()
		for _, u := range []store.User{p.alice, bob} {
			p.shows(t, u, "Version "+c.version+".")
			if _, page := p.get(t, &u, "/relay"); strings.Contains(page, `There is a newer one. <a id="to-update" href="https://github.com/besfort-ai/relay/blob/main/docs/update.md"`) != c.old {
				t.Errorf("a relay %s, old %v: %s", c.version, c.old, page)
			}
		}
		stop()
	}
}

// Two relays with the same key take turns. The page would say "Connected" all the time.
func TestTheSameRelayTwice(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	run := func(version string) {
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: version, Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }}
		go func() { _ = r.Connect(t.Context()) }()
	}
	run("one")
	p.shows(t, p.alice, connected)
	if _, page := p.get(t, &p.alice, "/relay"); strings.Contains(page, "in the last 30 minutes") {
		t.Errorf("one relay that connected once: %s", page)
	}
	run("two")
	bob := p.viewer(t)
	p.shows(t, bob, "times in the last 30 minutes.")
	p.shows(t, p.alice, "#the-relay-connects-again-and-again")
}
