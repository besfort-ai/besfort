// Package dbtest gives tests a real database.
package dbtest

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/db"
	"github.com/besfort-ai/besfort/migrations"
)

// AppRole is the role that the code under test works with. It is part of every PostgreSQL. The
// owner of a database may take it on, and it has no rights to what the owner made. So it stands
// in for the app's own role, and tests need no administrator who creates one.
const AppRole = "pg_database_owner"

// Pool connects to BESFORT_TEST_DATABASE_URL in a fresh schema with all migrations. It has only
// the rights that the app has on a server with two roles.
func Pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	app, _ := Pools(t)
	return app
}

// Pools also returns a pool for the role that owns the tables.
func Pools(t *testing.T) (app, owner *pgxpool.Pool) {
	t.Helper()
	dsn, _ := Schema(t)
	ctx := context.Background()
	owner = open(t, dsn, "")
	if err := db.Migrate(ctx, owner, migrations.FS, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if err := db.Grant(ctx, owner, AppRole); err != nil {
		t.Fatal(err)
	}
	return open(t, dsn, AppRole), owner
}

func open(t *testing.T, dsn, role string) *pgxpool.Pool {
	t.Helper()
	c, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		c.ConnConfig.RuntimeParams["role"] = role
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// without ends a test that has no database. A skipped test looks like a passed one, so whoever sets up a
// computer for the tests can say with BESFORT_TEST_NEEDS_DB=1 that there has to be one.
func without(t testing.TB) {
	t.Helper()
	const why = "BESFORT_TEST_DATABASE_URL is not set, so this test has no database (see CONTRIBUTING.md)"
	if os.Getenv("BESFORT_TEST_NEEDS_DB") != "" {
		t.Fatal(why)
	} else {
		t.Skip(why)
	}
}

// Schema creates an empty schema for one test and returns its name and an address that uses it.
// The name is random, so test runs at the same time don't disturb each other. The schema is
// removed after the test, also when the test fails.
// The role must be a normal role: superusers and BYPASSRLS roles skip Row-Level Security,
// which would make the isolation tests pass for the wrong reason.
func Schema(t *testing.T) (address, name string) {
	t.Helper()
	dsn := os.Getenv("BESFORT_TEST_DATABASE_URL")
	if dsn == "" {
		without(t)
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" {
		t.Fatal("BESFORT_TEST_DATABASE_URL must be a postgres:// address")
	}
	exec := func(sql string) error {
		ctx := context.Background()
		c, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		var privileged bool
		if err := c.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&privileged); err != nil {
			return err
		}
		if privileged {
			return errors.New("BESFORT_TEST_DATABASE_URL must use a role without SUPERUSER and BYPASSRLS")
		}
		_, err = c.Exec(ctx, sql)
		return err
	}
	name = "t_" + strings.ToLower(rand.Text())
	if err := exec("CREATE SCHEMA " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := exec("DROP SCHEMA " + name + " CASCADE"); err != nil {
			t.Errorf("removing the test schema: %v", err)
		}
	})
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String(), name
}
