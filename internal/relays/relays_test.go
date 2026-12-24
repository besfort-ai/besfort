package relays

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

// tooLate disconnects a relay right after its key was looked up.
type tooLate struct {
	*Hub
	by store.User
}

func (d tooLate) Key(ctx context.Context, relay string) (ed25519.PublicKey, error) {
	key, err := d.Hub.Key(ctx, relay)
	if err == nil {
		err = d.Disconnect(ctx, d.by)
	}
	return key, err
}

// Someone clicks "Disconnect" while the relay is connecting. It must not stay.
func TestDisconnectWhileARelayConnects(t *testing.T) {
	s := store.New(dbtest.Pool(t))
	u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	address := "http://" + ts.Listener.Addr().String()
	hub, err := New(t.Context(), s, audit.New(s), address, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if ts.Config.Handler, err = (&link.Server{Address: address, Directory: tooLate{hub, u}, Connected: hub.connected}).Handler(); err != nil {
		t.Fatal(err)
	}
	ts.Start()
	defer ts.Close()
	b, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "b", Name: "b", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.NewCode(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	code, err := hub.NewCode(t.Context(), u) // takes the place of the first, so the record names a
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := link.Enroll(t.Context(), address, link.Network{}, code, "office")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r := &link.Relay{Server: address, ID: id, Key: key, Version: "1", Run: func(context.Context, link.Call) link.Result { return link.Result{} }}
	if err := r.Connect(ctx); !errors.Is(err, link.ErrUnknownRelay) {
		t.Errorf("the relay stayed: %v", err)
	}
	changes, _, err := hub.trail.List(ctx, u.TenantID, audit.Filter{Kind: "changes"})
	if err != nil || len(changes) != 2 || changes[0].Change != audit.RelayDisconnected || changes[0].Target != "office" || changes[0].User != "a" || changes[1].Change != audit.RelayConnected || changes[1].Target != "office" || changes[0].UserID != u.ID || changes[1].UserID != u.ID || changes[1].User != "a" ||
		changes[0].Role != u.Role || changes[1].Role != u.Role || !strings.Contains(id, changes[1].TargetID) || changes[0].TargetID != changes[1].TargetID || changes[1].TargetID == "" {
		t.Errorf("the records: %+v %v", changes, err)
	}
}

// A healthy connection stays "connected", because it is written down again and again.
func TestSignOfLife(t *testing.T) {
	s := store.New(dbtest.Pool(t))
	u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	address := "http://" + ts.Listener.Addr().String()
	hub, err := New(t.Context(), s, audit.New(s), address, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	hub.every = 100 * time.Millisecond
	ts.Config.Handler = hub
	ts.Start()
	defer ts.Close()
	code, err := hub.NewCode(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := link.Enroll(t.Context(), address, link.Network{}, code, "office")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = (&link.Relay{Server: address, ID: id, Key: key, Version: "1", Run: func(context.Context, link.Call) link.Result { return link.Result{} }}).Connect(t.Context())
	}()
	wait := func(what string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			st, err := hub.Status(t.Context(), u.TenantID)
			if err == nil && st.Relay.Connected {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: %+v %v", what, st.Relay, err)
			}
		}
	}
	wait("after it connected")
	if err := s.InTenant(t.Context(), u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE relays SET last_seen_at = now() - interval '2 minutes'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wait("two minutes later")
}

// Whoever still has to show who they are can't take all connections to the database.
func TestManyStrangersAtOnce(t *testing.T) {
	s := store.New(dbtest.Pool(t))
	u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	hub, err := New(t.Context(), s, audit.New(s), "http://127.0.0.1", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for what, ask := range map[string]func(context.Context) error{
		"wrong codes":    func(ctx context.Context) error { _, err := hub.Enroll(ctx, u.TenantID+".wrong", nil, "x"); return err },
		"unknown relays": func(ctx context.Context) error { _, err := hub.Key(ctx, u.TenantID+".wrong"); return err },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		asked := make(chan error, 20)
		// The database is slow for them as long as this holds both tables.
		err := s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `LOCK TABLE relay_codes, relays IN ACCESS EXCLUSIVE MODE`); err != nil {
				return err
			}
			for range cap(asked) {
				go func() { asked <- ask(ctx) }()
			}
			for range 10 { // while they come in
				time.Sleep(20 * time.Millisecond)
				ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				err := s.Ping(ctx)
				cancel()
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Errorf("%s: nobody else gets to the database: %v", what, err)
		}
		for range cap(asked) { // each still gets its answer
			if err := <-asked; !errors.Is(err, link.ErrBadCode) && !errors.Is(err, link.ErrUnknownRelay) {
				t.Errorf("%s: %v", what, err)
			}
		}
		cancel()
	}
}

// The newest copy that is ready has the relays. Two copies don't push each other away in turns, and
// an older one gets them back when the newer one stops or crashes.
func TestTheNewestCopyHasTheRelays(t *testing.T) {
	pool := dbtest.Pool(t)
	s := store.New(pool)
	begin := func() (*Hub, func()) {
		done, stop := context.WithCancel(t.Context())
		h, err := New(done, s, audit.New(s), "http://localhost", slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		h.look = 10 * time.Millisecond
		h.Ready()
		return h, func() {
			stop()
			if err := h.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	takesRelays := func(h *Hub) bool {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", link.LinkPath, nil))
		return w.Code != http.StatusServiceUnavailable
	}
	until := func(what string, h *Hub, want bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); takesRelays(h) != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: takes relays = %t", what, !want)
			}
		}
	}
	run := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	older, stopOlder := begin()
	defer stopOlder()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) { // it has its number
		var copies int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM app_copies`).Scan(&copies); err != nil || time.Now().After(end) {
			t.Fatal("the first copy does not say that it is ready", err)
		} else if copies == 1 {
			break
		}
	}
	newer, stopNewer := begin()
	until("with a newer copy", older, false)
	for range 50 {
		if takesRelays(older) || !takesRelays(newer) {
			t.Fatal("the two copies take turns")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stopNewer()
	until("the newer copy stopped", older, true)

	run(`INSERT INTO app_copies DEFAULT VALUES`) // it says nothing more, like one that crashed
	until("with a copy that crashes soon", older, false)
	run(`UPDATE app_copies SET seen_at = now() - interval '1 minute' WHERE number = (SELECT max(number) FROM app_copies)`)
	until("the newer copy crashed", older, true)
}
