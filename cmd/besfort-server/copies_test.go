package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/store"
)

// An update starts the new copy next to the old one, and the web server in front sends everybody to
// the new one while the old one still runs. The relay moves there by itself.
func TestTheRelayMovesToTheNewCopy(t *testing.T) {
	dsn, _ := dbtest.Schema(t)
	var to atomic.Pointer[url.URL]
	front := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(to.Load()) }})
	t.Cleanup(front.Close)
	begin := func(entra *auth.EntraConfig) (*app, string) {
		cfg := testConfig(dsn)
		cfg.PublicURL, _ = url.Parse(front.URL)
		a := testApp(t, cfg)
		a.entra = entra
		base, _ := start(t, a)
		return a, base
	}
	ready := func() *app {
		a, base := begin(nil)
		waitReady(t, base, 20*time.Second)
		at, _ := url.Parse(base)
		to.Store(at)
		return a
	}
	first := ready()
	u, err := first.store.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	code, err := newCode(t, first.hub, store.New(first.pool), u)
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := link.Enroll(t.Context(), front.URL, link.Network{}, code, "office")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = (&link.Relay{Server: front.URL, ID: id, Key: key, Version: "1", Run: func(context.Context, link.Call) link.Result { return link.Result{} }}).Connect(t.Context())
	}()
	has := func(a *app) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); a.hub.Open(u.TenantID) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the relay does not come")
			}
		}
	}
	has(first)

	// A new version that never gets ready must not take the relay away.
	var tries atomic.Int32
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tries.Add(1)
		http.Error(w, "away", http.StatusBadGateway)
	}))
	t.Cleanup(away.Close)
	begin(&auth.EntraConfig{Authority: away.URL, ClientID: "c", ClientSecret: "test-only", RedirectURL: "http://localhost/cb", Allowed: func(string) bool { return true }})
	for tries.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var copies int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM app_copies`).Scan(&copies); err != nil || copies != 1 {
		t.Errorf("%d copies call themselves ready: %v", copies, err)
	}

	has(ready())
}

// newCode asks for a code in a browser of its own.
func newCode(t *testing.T, hub *relays.Hub, st *store.Store, u store.User) (string, error) {
	t.Helper()
	token, _, err := st.CreateSession(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return hub.NewCode(t.Context(), u, token)
}
