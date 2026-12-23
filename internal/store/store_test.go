package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

func testPool(t *testing.T) *pgxpool.Pool { return dbtest.Pool(t) }

func ident(tenant, subject string) store.Identity {
	return store.Identity{IdP: "entra", IdPTenantID: tenant, Subject: subject, Email: subject + "@" + tenant, Name: subject, TenantName: tenant}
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
	s := store.New(testPool(t))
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
