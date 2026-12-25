package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

func testPool(t *testing.T) *pgxpool.Pool { return dbtest.Pool(t) }

func ident(tenant, subject string) store.Identity {
	return store.Identity{IdP: "entra", IdPTenantID: tenant, Subject: subject, Email: subject + "@" + tenant, Name: subject, TenantName: tenant, Guest: store.GuestNo}
}

func TestFirstUserIsAdmin(t *testing.T) {
	s := store.New(testPool(t))
	ctx := context.Background()
	a, err := s.UpsertUser(ctx, ident("acme", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.UpsertUser(ctx, ident("acme", "bob"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.UpsertUser(ctx, ident("globex", "carol"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Role != "admin" || b.Role != "viewer" || other.Role != "admin" {
		t.Fatalf("roles: alice %s, bob %s, carol %s", a.Role, b.Role, other.Role)
	}
	if a.TenantID != b.TenantID || a.TenantID == other.TenantID {
		t.Fatal("tenants mixed up")
	}
	again, err := s.UpsertUser(ctx, ident("acme", "alice"))
	if err != nil || again.ID != a.ID || again.Role != "admin" {
		t.Fatalf("second sign-in must find the same admin: %+v %v", again, err)
	}
}

// A guest never becomes the admin by signing in, and nobody does when there was an admin before.
func TestWhoBecomesTheFirstAdmin(t *testing.T) {
	s := store.New(testPool(t))
	signIn := func(org, name, guest string) string {
		t.Helper()
		id := ident(org, name)
		id.Guest = guest
		u, err := s.UpsertUser(t.Context(), id)
		if errors.Is(err, store.ErrMaybeGuest) {
			return "refused"
		}
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := s.CreateSession(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		if u, err = s.UserBySession(t.Context(), token); err != nil {
			t.Fatal(err)
		}
		if u.NoAdmin {
			return u.Role + ", no admin"
		}
		return u.Role
	}
	inDatabase := func(org, sql string) {
		t.Helper()
		if err := s.InTenant(t.Context(), tenantOf(t, s, org), func(tx pgx.Tx) error { _, err := tx.Exec(t.Context(), sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ org, name, guest, want string }{
		{"guests", "gus", store.GuestYes, "viewer, no admin"},
		{"guests", "gus", store.GuestYes, "viewer, no admin"},
		{"guests", "mia", store.GuestNo, "admin"},
		{"guests", "gus", store.GuestNo, "viewer"},
		{"becomes a member", "gus", store.GuestYes, "viewer, no admin"},
		{"becomes a member", "gus", store.GuestNo, "admin"},
		{"unknown", "gus", "", "refused"},
		{"unknown", "gus", "", "refused"},
		{"unknown", "mia", store.GuestNo, "admin"},
		{"unknown", "gus", "", "viewer"},
		{"unknown", "mia", "", "admin"},
		{"guest, then unknown", "gus", store.GuestYes, "viewer, no admin"},
		{"guest, then unknown", "gus", "", "refused"},
		{"guest, then unknown", "gus", store.GuestNo, "admin"},
		{"admin is gone", "ann", store.GuestNo, "admin"},
		{"made by hand", "gus", store.GuestYes, "viewer, no admin"},
	} {
		if got := signIn(c.org, c.name, c.guest); got != c.want {
			t.Errorf("%s: %s, guest %q, is %s, want %s", c.org, c.name, c.guest, got, c.want)
		}
	}
	unknown := ident("only refused", "gus")
	unknown.Guest = ""
	if _, err := s.UpsertUser(t.Context(), unknown); !errors.Is(err, store.ErrMaybeGuest) {
		t.Errorf("nobody knows whether the first person is a guest: %v", err)
	}
	if all, err := s.Tenants(t.Context()); err != nil || slices.ContainsFunc(all, func(o store.Tenant) bool { return o.Name == "only refused" }) {
		t.Errorf("a refused sign-in leaves an organization: %+v %v", all, err)
	}
	inDatabase("admin is gone", `UPDATE users SET role = 'viewer'`)
	if got := signIn("admin is gone", "bob", store.GuestNo); got != "viewer" {
		t.Errorf("after the only admin is gone, the next one is %s", got)
	}
	inDatabase(store.NoName, `UPDATE users SET role = 'admin'`) // only a guest was there, who gave it no name
	if got := signIn("made by hand", "mia", store.GuestNo); got != "viewer" {
		t.Errorf("after somebody was made an admin in the database, the next one is %s", got)
	}

	// The first person who is not known to be a guest names the organization, once and for everybody.
	// At the end two of the three come back as guests, which changes nothing.
	answers := []string{store.GuestYes, store.GuestNo, ""}
	for i := range 27 {
		guests := []string{answers[i/9], answers[i/3%3], answers[i%3], store.GuestYes, store.GuestYes}
		want := store.NoName
		for n, guest := range guests {
			id := ident(fmt.Sprint("name ", i), strconv.Itoa(n%3))
			id.TenantName, id.Guest = strconv.Itoa(n)+".example", guest
			if want == store.NoName && guest == "" { // it would be the first admin
				if _, err := s.UpsertUser(t.Context(), id); !errors.Is(err, store.ErrMaybeGuest) {
					t.Errorf("guests %q: sign-in %d is not refused: %v", guests, n, err)
				}
				continue
			}
			if want == store.NoName && guest == store.GuestNo {
				want = id.TenantName
			}
			if u, err := s.UpsertUser(t.Context(), id); err != nil || u.TenantName != want {
				t.Errorf("guests %q: after sign-in %d the organization is called %q, want %q, %v", guests, n, u.TenantName, want, err)
			}
		}
	}

	var admins atomic.Int32
	var all sync.WaitGroup
	for i := range 20 {
		all.Go(func() {
			id := ident("at the same moment", strconv.Itoa(i))
			id.Guest = store.GuestNo
			if u, err := s.UpsertUser(t.Context(), id); err != nil {
				t.Error(err)
			} else if u.Role == store.Admin {
				admins.Add(1)
			}
		})
	}
	all.Wait()
	if n := admins.Load(); n != 1 {
		t.Errorf("%d of 20 people who signed in at the same moment are admins", n)
	}
}

// Somebody signs in while an admin changes a role. Neither may block the other for good.
func TestSignInDuringAChangeOfPeople(t *testing.T) {
	s := store.New(testPool(t))
	u, err := s.UpsertUser(t.Context(), ident("acme", "ann"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	signedIn := make(chan error, 1)
	err = s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := store.LockPeople(ctx, tx, u.TenantID); err != nil {
			return err
		}
		go func() { _, err := s.UpsertUser(ctx, ident("acme", "bob")); signedIn <- err }()
		for waits := false; !waits; time.Sleep(10 * time.Millisecond) {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks a JOIN pg_locks b USING (locktype, database, classid, objid, objsubid)
				WHERE a.locktype = 'advisory' AND a.pid = pg_backend_pid() AND a.granted AND NOT b.granted)`).Scan(&waits); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR KEY SHARE`, u.TenantID) // as every new record does
		return err
	})
	if err != nil {
		t.Errorf("the change: %v", err)
	}
	if err := <-signedIn; err != nil {
		t.Errorf("the sign-in: %v", err)
	}
}

func tenantOf(t *testing.T, s *store.Store, org string) string {
	t.Helper()
	all, err := s.Tenants(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range all {
		if one.Name == org {
			return one.ID
		}
	}
	t.Fatalf("no organization %q", org)
	return ""
}

func TestRowLevelSecurityKeepsTenantsApart(t *testing.T) {
	pool := testPool(t)
	s := store.New(pool)
	ctx := context.Background()
	a, _ := s.UpsertUser(ctx, ident("acme", "alice"))
	c, _ := s.UpsertUser(ctx, ident("globex", "carol"))

	count := func(tenant string) (n int) {
		t.Helper()
		err := s.InTenant(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(a.TenantID) != 1 || count(c.TenantID) != 1 {
		t.Fatal("each tenant must see exactly its own user")
	}
	// Without a tenant set, nothing is visible.
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n != 0 {
		t.Fatalf("no tenant set must see 0 users, saw %d (%v)", n, err)
	}
	// Writing a row for another tenant is refused.
	err := s.InTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (tenant_id, subject, email, display_name, role) VALUES ($1, 'x', 'x', 'x', 'viewer')`, c.TenantID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant insert must be refused by RLS, got %v", err)
	}
}

// Every table with tenant data must have forced Row-Level Security.
// A new table fails this test until it gets RLS or a reason in the list below.
func TestEveryTableHasForcedRLS(t *testing.T) {
	pool := testPool(t)
	noTenantData := map[string]string{
		"goose_db_version": "migration bookkeeping",
		"tenants":          "the tenant list itself; read before a tenant is known",
		"sessions":         "looked up by cookie hash before the tenant is known; holds no tenant content",
		"login_states":     "sign-ins in flight, before anyone is known",
		"app_copies":       "the running copies of the app",
	}
	rows, err := pool.Query(context.Background(), `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       has_table_privilege(c.oid, 'SELECT') AND NOT has_table_privilege(c.oid, 'TRUNCATE, TRIGGER, REFERENCES')
		       AND NOT (c.relname = 'audit_records' AND has_table_privilege(c.oid, 'UPDATE'))
		  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE c.relkind IN ('r', 'p') AND n.nspname = current_schema()`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var name string
		var rls, force, rights bool
		if err := rows.Scan(&name, &rls, &force, &rights); err != nil {
			t.Fatal(err)
		}
		seen++
		if !rights {
			t.Errorf("table %s needs a line with what the app may do, and no more, in internal/db/roles.go", name)
		}
		if _, ok := noTenantData[name]; ok {
			continue
		}
		if !rls || !force {
			t.Errorf("table %s needs ENABLE and FORCE ROW LEVEL SECURITY with a tenant policy", name)
		}
	}
	if seen < 5 {
		t.Fatalf("expected the control tables, saw %d", seen)
	}
}

func TestSessions(t *testing.T) {
	pool := testPool(t)
	s := store.New(pool)
	ctx := context.Background()
	u, _ := s.UpsertUser(ctx, ident("acme", "alice"))
	tok, _, err := s.CreateSession(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.UserBySession(ctx, tok)
	if err != nil || got.ID != u.ID || got.TenantName != "acme" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := s.UserBySession(ctx, tok+"x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	if err := s.RevokeSession(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserBySession(ctx, tok); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked token must be gone: %v", err)
	}

	// The clean-up takes this one and an expired one. Whoever is signed in stays signed in.
	old, _, err := s.CreateSession(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE revoked_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	live, _, err := s.CreateSession(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteOldSessions(ctx); err != nil || n != 2 {
		t.Errorf("deleted %d sessions, want 2: %v", n, err)
	}
	if _, err := s.UserBySession(ctx, old); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an expired session: %v", err)
	}
	if _, err := s.UserBySession(ctx, live); err != nil {
		t.Errorf("the clean-up signed somebody out: %v", err)
	}
}

func TestLoginStateWorksOnce(t *testing.T) {
	s := store.New(testPool(t))
	ctx := context.Background()
	state, err := s.SaveLoginState(ctx, store.LoginState{Provider: "microsoft", Nonce: "n", Verifier: "v", Next: "/audit?q=x"})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.TakeLoginState(ctx, state)
	if err != nil || ls.Nonce != "n" || ls.Verifier != "v" || ls.Next != "/audit?q=x" {
		t.Fatalf("got %+v, %v", ls, err)
	}
	if _, err := s.TakeLoginState(ctx, state); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second use must fail: %v", err)
	}
}
