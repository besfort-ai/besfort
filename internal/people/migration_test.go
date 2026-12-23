package people_test

import (
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/db"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/migrations"
)

// A database with all three earlier roles: only owners become admins.
func TestEarlierRolesBecomeTwo(t *testing.T) {
	address, _ := dbtest.Schema(t)
	pool, err := pgxpool.New(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	before, quiet := fstest.MapFS{}, slog.New(slog.DiscardHandler)
	files, _ := fs.Glob(migrations.FS, "*.sql")
	for _, name := range files {
		if name < "00009" {
			data, _ := fs.ReadFile(migrations.FS, name)
			before[name] = &fstest.MapFile{Data: data}
		}
	}
	if err := db.Migrate(t.Context(), pool, before, quiet); err != nil {
		t.Fatal(err)
	}
	st := store.New(pool)
	tenants := map[string]string{}
	for _, org := range []string{"acme", "globex"} {
		var id string
		if err := pool.QueryRow(t.Context(), `INSERT INTO tenants (name, idp, idp_tenant_id) VALUES ($1, 'dev', $1) RETURNING id`, org).Scan(&id); err != nil {
			t.Fatal(err)
		}
		tenants[org] = id
		if err := st.InTenant(t.Context(), id, func(tx pgx.Tx) error {
			for _, role := range []string{"owner", "approver", "viewer"} {
				if _, err := tx.Exec(t.Context(), `INSERT INTO users (tenant_id, subject, email, display_name, role) VALUES ($1, $2, '', $2, $2)`, id, role); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Migrate(t.Context(), pool, migrations.FS, quiet); err != nil {
		t.Fatal(err)
	}
	// The program from before would not know who was removed.
	if err := db.Migrate(t.Context(), pool, before, quiet); !errors.Is(err, db.ErrNewer) {
		t.Errorf("the older program starts with the newer database: %v", err)
	}
	f := &fixture{pool, pool, st, audit.New(st), people.New(st, audit.New(st))}
	for org, id := range tenants {
		got := f.now(t, id)
		slices.Sort(got)
		if !slices.Equal(got, []string{"approver viewer", "owner admin", "viewer viewer"}) {
			t.Errorf("%s: %v", org, got)
		}
	}
	// These organizations had their first admin long ago, so nobody becomes it by signing in now.
	if err := st.InTenant(t.Context(), tenants["acme"], func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE users SET role = 'viewer'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "new", Name: "new"}); err != nil || u.Role != store.Viewer {
		t.Errorf("somebody new is %s: %v", u.Role, err)
	}
}
