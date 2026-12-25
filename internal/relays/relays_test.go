package relays

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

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
	if _, err := newCode(t, hub, s, b); err != nil {
		t.Fatal(err)
	}
	code, err := newCode(t, hub, s, u) // takes the place of the first, so the record names a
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

// office connects a relay to a new hub that ends with done. waits returns when the hub calls it connected.
func office(t *testing.T, done context.Context, every time.Duration) (hub *Hub, u store.User, waits func(when string)) {
	t.Helper()
	s := store.New(dbtest.Pool(t))
	u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "a", Name: "a", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	address := "http://" + ts.Listener.Addr().String()
	if hub, err = New(done, s, audit.New(s), address, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	hub.every = every
	ts.Config.Handler = hub
	ts.Start()
	t.Cleanup(ts.Close)
	code, err := newCode(t, hub, s, u)
	if err != nil {
		t.Fatal(err)
	}
	id, key, err := link.Enroll(t.Context(), address, link.Network{}, code, "office")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = (&link.Relay{Server: address, ID: id, Key: key, Version: "1",
			Tools: []link.Tool{{Name: "look", Description: "Looks", InputSchema: json.RawMessage(`{"type":"object"}`), Access: link.ReadOnly}},
			Run:   func(context.Context, link.Call) link.Result { return link.Result{} },
		}).Connect(t.Context())
	}()
	return hub, u, func(when string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			st, err := hub.Status(t.Context(), u.TenantID)
			if err == nil && st.Relay.Connected && hub.Open(u.TenantID) != nil {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: %+v %v", when, st.Relay, err)
			}
		}
	}
}

// A healthy connection stays "connected", because it is written down again and again.
func TestSignOfLife(t *testing.T) {
	hub, u, waits := office(t, t.Context(), 100*time.Millisecond)
	waits("after it connected")
	if err := hub.store.InTenant(t.Context(), u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE relays SET last_seen_at = now() - interval '2 minutes'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	waits("two minutes later")
}

// When the server stops, a relay stays in the list until the database knows, but gets no more calls.
// Without it in the list, it would look like one that moves here from another copy of the app.
func TestARelayLeavesInOrder(t *testing.T) {
	done, stop := context.WithCancel(t.Context())
	defer stop()
	hub, u, waits := office(t, done, time.Hour)
	waits("after it connected")
	if err := hub.store.InTenant(t.Context(), u.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM relays FOR UPDATE`); err != nil {
			return err
		}
		stop()
		time.Sleep(200 * time.Millisecond)
		o := hub.Open(u.TenantID)
		if o == nil {
			return errors.New("the relay left the list before the database knew it")
		}
		pat := link.Party{ID: "1", Name: "Pat"}
		if _, err := o.Call(t.Context(), link.Call{Tool: "look", Person: pat, Connection: pat}); !errors.Is(err, link.ErrDisconnected) {
			t.Errorf("a call to a relay that leaves: %v", err)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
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

// An organization whose rows are slow keeps nobody else waiting, and a relay that was here before not even when
// several of them are slow.
func TestSlowOrganizations(t *testing.T) {
	pool := dbtest.Pool(t)
	s := store.New(pool)
	five := pool.Config() // as many as a server has when nobody says another number
	five.MaxConns = 5
	hubs, err := pgxpool.NewWithConfig(t.Context(), five)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hubs.Close)
	own := store.New(hubs)
	hub, err := New(t.Context(), own, audit.New(own), "http://127.0.0.1", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	hub.limit = time.Second
	var users []store.User
	var codes []string
	for _, name := range []string{"slow1", "slow2", "fine", "here"} {
		u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: name, Subject: "a", Name: "a", TenantName: name})
		if err != nil {
			t.Fatal(err)
		}
		code := u.TenantID + "." + name
		if err := s.InTenant(t.Context(), u.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `INSERT INTO relay_codes (tenant_id, code_hash, expires_at, user_id) VALUES ($1, $2, now() + interval '1 hour', $3)`, u.TenantID, hash(code), u.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		users, codes = append(users, u), append(codes, code)
	}
	slow1, slow2, fine, here := users[0].TenantID, users[1].TenantID, users[2].TenantID, users[3].TenantID
	id, err := hub.Enroll(t.Context(), codes[3], make([]byte, 32), "x")
	if err != nil {
		t.Fatal(err)
	}
	hub.mu.Lock()
	hub.arrived(here, strings.TrimPrefix(id, here+"."), time.Now())
	hub.mu.Unlock()

	quick := func(what string, ask func() error) {
		t.Helper()
		begin := time.Now()
		if err := ask(); err != nil || time.Since(begin) > 700*time.Millisecond {
			t.Errorf("%s: %v after %v", what, err, time.Since(begin))
		}
	}
	unknown := func() error {
		if _, err := hub.Key(t.Context(), fine+".unknown"); !errors.Is(err, link.ErrUnknownRelay) {
			return fmt.Errorf("want an unknown relay: %w", err)
		}
		return nil
	}
	known := func() error { _, err := hub.Key(t.Context(), id); return err }
	// slowly holds the code of an organization and lets several use it.
	slowly := func(tenantID, code string, then func()) {
		t.Helper()
		var wait sync.WaitGroup
		if err := s.InTenant(t.Context(), tenantID, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `SELECT FROM relay_codes FOR UPDATE`); err != nil {
				return err
			}
			for range 4 {
				wait.Go(func() { // it ends with the limit
					ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
					defer cancel()
					if _, err := hub.Enroll(ctx, code, nil, "x"); !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
						t.Errorf("a code that nobody can look up: %v", err)
					}
				})
			}
			time.Sleep(150 * time.Millisecond) // until they wait
			then()
			wait.Wait()
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	slowly(slow1, codes[0], func() {
		quick("another organization, while one is slow", unknown)
		slowly(slow2, codes[1], func() {
			quick("a relay that was here, while two are slow", known)
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			if _, err := hub.Key(ctx, here+".unknown"); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("another relay of the same organization doesn't wait: %v", err)
			}
		})
	})
	quick("after that", unknown)
	if err := s.InTenant(t.Context(), slow1, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `LOCK TABLE relay_codes, relays IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		for what, ask := range map[string]func() error{
			"a code":  func() error { _, err := hub.Enroll(t.Context(), codes[0], nil, "x"); return err },
			"a relay": func() error { _, err := hub.Key(t.Context(), slow1+".unknown"); return err },
		} {
			begin := time.Now()
			if err := ask(); !errors.Is(err, context.DeadlineExceeded) || time.Since(begin) > 5*time.Second {
				t.Errorf("%s is looked up without an end: %v after %v", what, err, time.Since(begin))
			}
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	hub.lines.mu.Lock()
	defer hub.lines.mu.Unlock()
	if len(hub.lines.each) != 0 || len(hub.lines.known) != 0 || len(hub.lines.others) != 0 {
		t.Errorf("somebody still has a place: %+v", hub.lines)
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

// newCode asks for a code in a browser of its own.
func newCode(t *testing.T, hub *Hub, st *store.Store, u store.User) (string, error) {
	t.Helper()
	token, _, err := st.CreateSession(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return hub.NewCode(t.Context(), u, token)
}
