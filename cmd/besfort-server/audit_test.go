package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestAuditVerifyNamesTheFirstBrokenRecord(t *testing.T) {
	ctx := context.Background()
	pool, owner := dbtest.Pools(t)
	s := store.New(pool)
	log := audit.New(s)
	var none bytes.Buffer
	if err := verifyChains(ctx, s, &none); err == nil || !strings.Contains(err.Error(), "nobody has signed in to this database yet") || !strings.Contains(err.Error(), "BESFORT_DATABASE_URL") || none.Len() > 0 {
		t.Errorf("without an organization: %v %s", err, &none)
	}
	dsn, _ := dbtest.Schema(t)
	empty, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if err := verifyChains(ctx, store.New(empty), &none); !errors.Is(err, errNoTables) || none.Len() > 0 {
		t.Errorf("without tables: %v", err)
	}
	var ids []string
	for _, name := range []string{"acme", "globex"} {
		u, err := s.UpsertUser(ctx, store.Identity{IdP: "dev", IdPTenantID: name, Subject: "s", TenantName: name})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.TenantID)
		for range 3 {
			if _, err := log.Append(ctx, u.TenantID, audit.Call{UserID: "u", Tool: "t", Decision: audit.Allowed, Outcome: audit.OK}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var out bytes.Buffer
	if err := verifyChains(ctx, s, &out); err != nil || strings.Count(out.String(), ": ok, 3 records\n") != 2 {
		t.Fatalf("intact chains: %v\n%s", err, &out)
	}
	err = store.New(owner).InTenant(ctx, ids[0], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `ALTER TABLE audit_records DISABLE TRIGGER audit_update; UPDATE audit_records SET device = 'x' WHERE seq > 1`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := verifyChains(ctx, s, &out); err == nil {
		t.Error("a broken chain must be an error, so the command fails")
	}
	if got := out.String(); !strings.Contains(got, ids[0]+` "acme": BROKEN at record 2: its content was changed`) ||
		!strings.Contains(got, ids[1]+` "globex": ok, 3 records`) {
		t.Errorf("output:\n%s", got)
	}

	// An organization that can't be checked does not hide the next one. Reading acme's records fails now.
	if _, err := owner.Exec(ctx, `CREATE POLICY fails ON audit_records AS RESTRICTIVE USING (tenant_id <> '`+ids[0]+`' OR 1 / (seq - seq) = 1)`); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := verifyChains(ctx, s, &out); err == nil {
		t.Error("a chain that can't be checked must be an error")
	}
	if got := out.String(); !strings.Contains(got, ids[0]+` "acme": NOT CHECKED: `) || !strings.Contains(got, ids[1]+` "globex": ok, 3 records`) {
		t.Errorf("output:\n%s", got)
	}
}

// The running server deletes what is old when it starts, and what gets old later.
func TestServerCleansUpOldRecords(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Pool(t)
	s := store.New(pool)
	u, err := s.UpsertUser(ctx, store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "s", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	// addOld writes a record that is old already, because the database refuses a later change, and
	// a session that ended.
	addOld := func() {
		t.Helper()
		token, _, err := s.CreateSession(ctx, u)
		if err == nil {
			err = s.RevokeSession(ctx, token)
		}
		if err != nil {
			t.Fatal(err)
		}
		err = s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO audit_chains (tenant_id) SELECT id FROM tenants ON CONFLICT DO NOTHING;
				INSERT INTO audit_records SELECT tenant_id, last_seq + 1, now() - interval '8 days', 'u', '', '', '', '', 't', NULL,
				       'allowed', '', 'ok', 0, 0, '', last_hash, repeat('a', 64) FROM audit_chains`)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	waitGone := func() {
		t.Helper()
		end := time.Now().Add(5 * time.Second)
		for left := 1; left > 0; time.Sleep(5 * time.Millisecond) {
			err := s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_records) + (SELECT count(*) FROM sessions)`).Scan(&left)
			})
			if err != nil || time.Now().After(end) {
				t.Fatalf("%d old records and sessions are still there, %v", left, err)
			}
		}
	}

	a := testApp(t, testConfig("postgres://u@127.0.0.1:1/d"))
	a.pool.Close()
	a.pool, a.store = pool, s
	a.migrate = func(context.Context) error { return nil } // the test database has them
	a.cleanUpEvery = 10 * time.Millisecond
	addOld()
	_, stop := start(t, a)
	waitGone()
	addOld()
	waitGone()
	stop()
}
