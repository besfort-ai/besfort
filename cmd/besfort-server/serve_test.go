package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/server"
	"github.com/besfort-ai/besfort/internal/store"
)

func testConfig(dsn string) config.Config {
	u, _ := url.Parse("http://localhost:8080")
	return config.Config{Stage: config.StageLocal, PublicURL: u, DBAuth: "url", DatabaseURL: dsn, DevSignIn: true}
}

func testApp(t *testing.T, cfg config.Config) *app {
	t.Helper()
	a, err := newApp(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.firstPause, a.maxPause = 5*time.Millisecond, 20*time.Millisecond
	return a
}

// start runs a and returns its address and a function that stops it. Stopping must be
// quick, whatever the app is waiting for.
func start(t *testing.T, a *app) (base string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startOn(t, a, ln)
}

func startOn(t *testing.T, a *app, ln net.Listener) (base string, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.run(ctx, ln) }()
	var stopped bool
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		http.DefaultClient.CloseIdleConnections() // Go opens spare ones, and the server waits 5 seconds for them
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the app did not stop")
		}
	}
	t.Cleanup(stop)
	return "http://" + ln.Addr().String(), stop
}

var noRedirect = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func fetch(t *testing.T, c *http.Client, method, u string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "besfort_session", Value: "some-session"})
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

// wantClosed checks that the app is alive and that nothing but its health works.
func wantClosed(t *testing.T, base string) {
	t.Helper()
	if code, body := fetch(t, noRedirect, "GET", base+"/healthz"); code != 200 || body != "ok "+buildVersion()+"\n" {
		t.Fatalf("healthz = %d %q", code, body)
	}
	for _, req := range []string{
		"GET /readyz", "GET /", "GET /signin", "POST /signin/dev", "POST /signin/microsoft",
		"GET /auth/callback/dev?state=s&code=c", "GET /auth/callback/microsoft?state=s&code=c",
		"GET /dev/signin", "POST /dev/signin", "POST /signout", "POST /mcp", "POST /oauth/token",
	} {
		method, path, _ := strings.Cut(req, " ")
		if code, _ := fetch(t, noRedirect, method, base+path); code != http.StatusServiceUnavailable {
			t.Errorf("%s = %d, want 503", req, code)
		}
	}
}

func waitReady(t *testing.T, base string, limit time.Duration) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if code, body := fetch(t, noRedirect, "GET", base+"/readyz"); code == 200 && body == "ready\n" {
			return
		}
	}
	t.Fatal("never became ready")
}

func TestStartWithoutDatabase(t *testing.T) {
	refuses, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = refuses.Close() // nobody listens there now

	// Like a stopped Azure server: the connect never gets an answer.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	for name, ln := range map[string]net.Listener{"refuses": refuses, "never answers": silent} {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			base, stop := start(t, testApp(t, testConfig("postgres://u:p@"+ln.Addr().String()+"/d?sslmode=disable")))
			wantClosed(t, base)
			if took := time.Since(began); took > 3*time.Second {
				t.Errorf("first answers took %s", took)
			}
			time.Sleep(100 * time.Millisecond) // several tries later
			wantClosed(t, base)
			stop()
		})
	}
}

// pingStore answers Ping and starts a sign-in. Any other store call would panic on the nil Store.
type pingStore struct{ server.Store }

func (pingStore) Ping(context.Context) error { return nil }

func (pingStore) SaveLoginState(context.Context, store.LoginState) (string, error) {
	return "state", nil
}

// The database comes first, Microsoft's discovery later. The app opens only after both.
func TestOpensAfterMigrationsAndDiscovery(t *testing.T) {
	var databaseUp, microsoftUp atomic.Bool
	var discoveries atomic.Int32
	ms := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discoveries.Add(1)
		if !microsoftUp.Load() {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		base := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 base + "/{tenantid}/v2.0",
			"authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys",
		})
	}))
	defer ms.Close()

	a := testApp(t, testConfig("postgres://u@127.0.0.1:1/d"))
	a.store = pingStore{}
	a.migrate = func(context.Context) error {
		if !databaseUp.Load() {
			return errors.New("database away")
		}
		return nil
	}
	a.entra = &auth.EntraConfig{Authority: ms.URL, ClientID: "c", ClientSecret: "test-only", RedirectURL: "http://localhost/cb", Allowed: func(string) bool { return true }}

	base, _ := start(t, a)
	wantClosed(t, base)
	if n := discoveries.Load(); n != 0 {
		t.Errorf("discovery ran %d times before the migrations", n)
	}
	databaseUp.Store(true)
	for end := time.Now().Add(5 * time.Second); discoveries.Load() < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("discovery is not retried")
		}
	}
	wantClosed(t, base)
	microsoftUp.Store(true)
	waitReady(t, base, 5*time.Second)
	if code, body := fetch(t, noRedirect, "GET", base+"/healthz"); code != 200 || body != "ok "+buildVersion()+"\n" {
		t.Errorf("healthz = %d %q", code, body)
	}
	if code, _ := fetch(t, noRedirect, "GET", base+"/static/app.css"); code != 200 {
		t.Errorf("static file = %d", code)
	}
}

// The same with a real Postgres that becomes reachable only after the app has started. The app
// gets two roles from its settings, and all below works with the one that owns nothing.
func TestRealDatabaseComesUpLater(t *testing.T) {
	dsn, schema := dbtest.Schema(t)
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var up atomic.Bool
	var silent atomic.Bool
	u.Host = switchTo(t, u.Host, &up, &silent)

	t.Setenv("BESFORT_STAGE", "local")
	t.Setenv("BESFORT_PUBLIC_URL", "http://localhost:8080")
	t.Setenv("BESFORT_DEV_SIGNIN", "1")
	t.Setenv("BESFORT_MIGRATE_DATABASE_URL", u.String())
	q := u.Query()
	q.Set("role", dbtest.AppRole)
	u.RawQuery = q.Encode()
	t.Setenv("BESFORT_DATABASE_URL", u.String())
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	a := testApp(t, cfg)
	base, stop := start(t, a)
	wantClosed(t, base)
	var tables int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = $1`, schema).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("%d tables before the database is reachable (%v)", tables, err)
	}

	up.Store(true)
	// goose waits 5 seconds between tries when another package's test holds its lock.
	waitReady(t, base, 30*time.Second)

	var forced bool
	if err := admin.QueryRow(ctx, `SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = '`+schema+`.users'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("users must have forced Row-Level Security once the app is ready (%v)", err)
	}
	// Sign-in now works against the real tables.
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	if code, body := fetch(t, c, "POST", base+"/signin/dev"); code != 200 || !strings.Contains(body, "Dev sign-in") {
		t.Fatalf("start of sign-in = %d", code)
	}
	// AI clients find the way to the sign-in.
	if code, _ := fetch(t, c, "POST", base+"/mcp"); code != http.StatusUnauthorized {
		t.Errorf("the MCP address without a token = %d", code)
	}
	// They are out when their organization may no longer sign in. This server lets no Entra one in.
	for idp, out := range map[string]bool{"dev": false, "entra": true} {
		tenant, user, connection := uuid.NewString(), uuid.NewString(), uuid.NewString()
		token := "besfort_access_" + tenant + "_" + strings.Repeat("A", 52)
		hash := sha256.Sum256([]byte(token))
		err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
			var errs []error
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`SELECT set_config('search_path', $1, true), set_config('besfort.tenant_id', $2, true)`, []any{schema, tenant}},
				{`INSERT INTO tenants (id, name, idp, idp_tenant_id) VALUES ($1, 'Example', $2, 'example')`, []any{tenant, idp}},
				{`INSERT INTO users (id, tenant_id, subject, email, display_name, role) VALUES ($1, $2, 's', 'pat@example.com', 'Pat', 'admin')`, []any{user, tenant}},
				{`INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource) VALUES ($1, $2, $3, 'laptop', 'c', 'C', $4)`, []any{connection, tenant, user, a.cfg.PublicURL.String() + "/mcp"}},
				{`INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at) VALUES ($1, $2, $3, 'access', '{}', now() + interval '1 hour')`, []any{hash[:], tenant, connection}},
			} {
				_, err := tx.Exec(ctx, q.sql, q.args...)
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if (res.StatusCode == http.StatusUnauthorized) != out {
			t.Errorf("a client of an organization from %s = %d", idp, res.StatusCode)
		}
		if out && !strings.Contains(res.Header.Get("WWW-Authenticate"), "invalid_token") {
			t.Error("a client whose access has ended does not learn that it has to sign in again")
		}
	}

	// A database that does not answer any more does not hold up the stop.
	silent.Store(true)
	if code, _ := fetch(t, noRedirect, "GET", base+"/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("readyz with a silent database = %d", code)
	}
	stop()
}

// switchTo listens on a new address. It passes connections on to target while up is true
// and drops them otherwise, the open ones as soon as something is sent. While silent is true, connections stay open and nothing gets through.
func switchTo(t *testing.T, target string, up, silent *atomic.Bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			if !up.Load() {
				_ = in.Close()
				continue
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(quiet{out, up, silent}, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(quiet{in, up, silent}, out); _ = in.Close() }()
		}
	}()
	return ln.Addr().String()
}

// quiet swallows everything while silent is true, and fails while up is not.
type quiet struct {
	io.Writer
	up, silent *atomic.Bool
}

func (q quiet) Write(b []byte) (int, error) {
	if q.silent.Load() {
		return len(b), nil
	}
	if !q.up.Load() {
		return 0, net.ErrClosed
	}
	return q.Writer.Write(b)
}

func TestGoogleSignInFollowsTheSettings(t *testing.T) {
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys",
		})
	}))
	defer google.Close()
	cfg := testConfig("postgres://u@127.0.0.1:1/d")
	cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.GoogleDomains = "the-app", "test-only", []string{"example.com"}
	a := testApp(t, cfg)
	a.store, a.migrate = pingStore{}, func(context.Context) error { return nil }
	if a.google.ClientSecret != "test-only" || !a.google.Allowed("example.com") || a.google.Allowed("other.example") {
		t.Error("the secret or the list of organizations is not the one from the settings")
	}
	a.google.Issuer = google.URL
	base, _ := start(t, a)
	waitReady(t, base, 5*time.Second)
	res, err := noRedirect.Post(base+"/signin/google", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	to, err := res.Location()
	if err != nil {
		t.Fatalf("status %d: %v", res.StatusCode, err)
	}
	if q := to.Query(); "http://"+to.Host != google.URL || q.Get("client_id") != "the-app" || q.Get("hd") != "example.com" || q.Get("redirect_uri") != "http://localhost:8080/auth/callback/google" {
		t.Errorf("the sign-in leads to %s", to)
	}

	// Without hd Google doesn't name the organization of an account, and then nobody gets in.
	for _, domains := range [][]string{{"example.com", "second.example"}, {config.AnyTenant}} {
		cfg.GoogleDomains = domains
		a := testApp(t, cfg)
		a.google.Issuer = google.URL
		g, err := auth.NewGoogle(t.Context(), *a.google)
		if err != nil {
			t.Fatal(err)
		}
		if to, _ := url.Parse(g.AuthURL("s", "n", "v")); to.Query().Get("hd") != "*" {
			t.Errorf("the sign-in for %v leads to %s", domains, to)
		}
	}
}

func TestInactiveMenuOnProdIsIgnoredWithALine(t *testing.T) {
	for _, ignored := range []bool{true, false} {
		cfg := testConfig("postgres://u@127.0.0.1:1/d")
		cfg.InactiveMenuIgnored = ignored
		var out strings.Builder
		a, err := newApp(context.Background(), cfg, slog.New(slog.NewTextHandler(&out, nil)))
		if err != nil {
			t.Fatal(err)
		}
		a.pool.Close()
		if strings.Contains(out.String(), "BESFORT_INACTIVE_MENU is ignored on the prod stage") != ignored {
			t.Errorf("ignored = %v, log: %s", ignored, out.String())
		}
	}
}

func TestWrongSettingsStopAtOnce(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := newApp(context.Background(), testConfig("postgres://u@h:notaport/d"), log); err == nil {
		t.Error("a broken database URL must stop the start")
	}

	t.Setenv("BESFORT_STAGE", "local")
	t.Setenv("BESFORT_DATABASE_URL", "postgres://u@127.0.0.1:1/d")
	t.Setenv("BESFORT_DEV_SIGNIN", "")
	if err := serve(context.Background(), log); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("no sign-in method: %v", err)
	}

	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	t.Setenv("BESFORT_DEV_SIGNIN", "1")
	t.Setenv("BESFORT_ADDR", taken.Addr().String())
	if err := serve(context.Background(), log); err == nil {
		t.Error("a taken address must stop the start")
	}
}

// The end of a relay's connection is written down before the database is closed, also when the
// database is slow. Otherwise the pages call a relay connected that is not.
func TestStopWritesDownThatRelaysAreGone(t *testing.T) {
	dsn, _ := dbtest.Schema(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(dsn)
	cfg.PublicURL, _ = url.Parse("http://" + ln.Addr().String())
	cfg.DBConnections = 1
	a := testApp(t, cfg)
	if n := a.pool.Config().MaxConns; n != 1 {
		t.Fatalf("the app may open %d connections", n)
	}
	base, stop := startOn(t, a, ln)
	waitReady(t, base, 20*time.Second)

	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st := store.New(pool)
	hub, err := relays.New(t.Context(), st, audit.New(st), base, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	code, err := newCode(t, hub, st, u)
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := link.Enroll(t.Context(), base, link.Network{}, code, "office")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = (&link.Relay{Server: base, ID: id, Key: key, Version: "1", Run: func(context.Context, link.Call) link.Result { return link.Result{} }}).Connect(t.Context())
	}()
	connected := func() bool {
		s, err := hub.Status(t.Context(), u.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		return s.Relay != nil && s.Relay.Connected
	}
	for end := time.Now().Add(10 * time.Second); !connected(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the relay did not connect")
		}
	}

	busy, err := a.pool.Acquire(t.Context()) // the only connection of the app
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, busy.Release)
	stop()
	if connected() {
		t.Error("the relay is still connected to a stopped server")
	}
}
