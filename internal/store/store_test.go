package store_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/db"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/migrations"
)

// testPool connects to BESFORT_TEST_DATABASE_URL in a fresh schema with all migrations.
// The role must be a normal role: superusers and BYPASSRLS roles skip Row-Level Security,
// which would make the isolation tests pass for the wrong reason.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("BESFORT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("BESFORT_TEST_DATABASE_URL not set; database tests skipped")
	}
	ctx := context.Background()
	schema := "t_" + strings.ToLower(strings.NewReplacer("/", "_", " ", "_", "-", "_").Replace(t.Name()))
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	var privileged bool
	if err := admin.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&privileged); err != nil {
		t.Fatal(err)
	}
	if privileged {
		t.Fatal("BESFORT_TEST_DATABASE_URL must use a role without SUPERUSER and BYPASSRLS")
	}
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE; CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool, migrations.FS, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return pool
}

func ident(tenant, subject string) store.Identity {
	return store.Identity{IdP: "entra", IdPTenantID: tenant, Subject: subject, Email: subject + "@" + tenant, Name: subject, TenantName: tenant}
}

func TestFirstUserIsOwner(t *testing.T) {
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
	if a.Role != "owner" || b.Role != "viewer" || other.Role != "owner" {
		t.Fatalf("roles: alice %s, bob %s, carol %s", a.Role, b.Role, other.Role)
	}
	if a.TenantID != b.TenantID || a.TenantID == other.TenantID {
		t.Fatal("tenants mixed up")
	}
	again, err := s.UpsertUser(ctx, ident("acme", "alice"))
	if err != nil || again.ID != a.ID || again.Role != "owner" {
		t.Fatalf("second sign-in must find the same owner: %+v %v", again, err)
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
	}
	rows, err := pool.Query(context.Background(), `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
		  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE c.relkind IN ('r', 'p') AND n.nspname = current_schema()`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var name string
		var rls, force bool
		if err := rows.Scan(&name, &rls, &force); err != nil {
			t.Fatal(err)
		}
		seen++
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
	state, err := s.SaveLoginState(ctx, store.LoginState{Provider: "microsoft", Nonce: "n", Verifier: "v"})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.TakeLoginState(ctx, state)
	if err != nil || ls.Nonce != "n" || ls.Verifier != "v" {
		t.Fatalf("got %+v, %v", ls, err)
	}
	if _, err := s.TakeLoginState(ctx, state); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second use must fail: %v", err)
	}
}
