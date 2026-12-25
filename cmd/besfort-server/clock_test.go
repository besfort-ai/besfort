package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

// With a clock that runs days ahead, every record looks old. The records of this test are as old as the
// clock is wrong, so they were written today.
func TestAWrongClockDeletesNothing(t *testing.T) {
	ctx := t.Context()
	pool, owner := dbtest.Pools(t)
	s := store.New(pool)
	u, err := s.UpsertUser(ctx, store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "s", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	inTenant := func(do func(tx pgx.Tx) error) {
		t.Helper()
		if err := s.InTenant(ctx, u.TenantID, do); err != nil {
			t.Fatal(err)
		}
	}
	write := func() {
		t.Helper()
		inTenant(func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO audit_chains (tenant_id) SELECT id FROM tenants ON CONFLICT DO NOTHING;
			INSERT INTO audit_records SELECT tenant_id, last_seq + 1, now() - interval '8 days', 'u', '', '', '', '', 't', NULL,
			       'allowed', '', 'ok', 0, 0, '', last_hash, repeat('a', 64) FROM audit_chains`)
			return err
		})
	}
	left := func() (n int) {
		t.Helper()
		inTenant(func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM audit_records`).Scan(&n)
		})
		return n
	}
	write()

	type answer struct {
		off, age time.Duration // how much earlier it is than this computer says, and how old the answer is
		noDate   bool
		status   int
	}
	// A question of the clean-up before can still be on its way when the next answer is set.
	var next atomic.Pointer[answer]
	clock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			t.Errorf("asked for %s", r.URL.Path)
		}
		now := next.Load()
		w.Header().Set("Date", time.Now().Add(-now.off-now.age).UTC().Format(http.TimeFormat))
		if now.noDate {
			w.Header()["Date"] = nil
		}
		if now.age > 0 {
			w.Header().Set("Age", strconv.Itoa(int(now.age.Seconds())))
		}
		w.WriteHeader(now.status)
	}))
	defer clock.Close()

	// run lets the clean-up run until it deleted the record, or said three times why not.
	run := func(set func(a *app)) (n int, said string) {
		t.Helper()
		var log lockedBuffer
		a := testApp(t, testConfig("postgres://u@127.0.0.1:1/d"))
		a.pool.Close()
		a.pool, a.log = pool, slog.New(slog.NewTextHandler(&log, nil))
		a.entra, a.google, a.cleanUpEvery = nil, nil, 5*time.Millisecond
		set(a)
		ctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.cleanUp(ctx) }()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(log.String(), "deleted=") && strings.Count(log.String(), "\n") < 3; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the clean-up deletes nothing and says nothing")
			}
		}
		cancel()
		<-done
		return left(), log.String()
	}
	microsoft := func(a *app) { a.entra = &auth.EntraConfig{Authority: clock.URL} }
	google := func(a *app) { a.google = &auth.GoogleConfig{Issuer: clock.URL} }
	// Only the look at the clock asks for clock_timestamp(), so with this one only the database is wrong.
	if _, err := owner.Exec(ctx, `CREATE FUNCTION clock_timestamp() RETURNS timestamptz VOLATILE LANGUAGE sql AS
		$$ SELECT pg_catalog.clock_timestamp() + interval '8 days' $$`); err != nil {
		t.Fatal(err)
	}
	ahead := pool.Config()
	ahead.ConnConfig.RuntimeParams["search_path"] += ",pg_catalog"
	other, err := pgxpool.NewWithConfig(ctx, ahead)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	for _, c := range []struct {
		name     string
		set      func(a *app)
		off, age time.Duration
		noDate   bool
		want     string
	}{
		{"8 days ahead", microsoft, 8 * 24 * time.Hour, 0, false, "set the clock of the server"},
		{"8 days ahead, with Google", google, 8 * 24 * time.Hour, 0, false, "set the clock of the server"},
		{"11 minutes ahead", microsoft, 11 * time.Minute, 0, false, "set the clock of the server"},
		{"an hour behind", microsoft, -time.Hour, 0, false, "set the clock of the server"},
		{"8 days ahead, from a cache", google, 8 * 24 * time.Hour, 50 * time.Minute, false, "set the clock of the server"},
		{"only the database, 8 days ahead", func(a *app) { microsoft(a); a.pool = other }, 0, 0, false, "set the clock of the server"},
		{"no date", microsoft, 0, 0, true, "no answer to compare the clock with"},
		{"nobody answers", func(a *app) { a.google = &auth.GoogleConfig{Issuer: "http://127.0.0.1:1"} }, 0, 0, false, "no answer to compare the clock with"},
	} {
		next.Store(&answer{c.off, c.age, c.noDate, http.StatusOK})
		if n, said := run(c.set); n != 1 || !strings.Contains(said, "nothing old was deleted") || !strings.Contains(said, c.want) {
			t.Errorf("%s: %d records left, and the log says %q", c.name, n, said)
		}
	}
	next.Store(&answer{status: http.StatusServiceUnavailable})
	if n, said := run(microsoft); n != 1 || !strings.Contains(said, "no answer to compare the clock with") {
		t.Errorf("an answer with an error: %d records left, and the log says %q", n, said)
	}
	// The answer of Google often comes from a cache, and is almost an hour old.
	next.Store(&answer{off: 9 * time.Minute, age: 50 * time.Minute, status: http.StatusOK})
	if n, said := run(google); n != 0 || !strings.Contains(said, "deleted=1") {
		t.Errorf("with the right clock %d records are left, and the log says %q", n, said)
	}
	for what, set := range map[string]func(a *app){
		"only Google answers":    func(a *app) { google(a); a.entra = &auth.EntraConfig{Authority: "http://127.0.0.1:1"} },
		"only Microsoft answers": func(a *app) { microsoft(a); a.google = &auth.GoogleConfig{Issuer: "http://127.0.0.1:1"} },
	} {
		write()
		if n, said := run(set); n != 0 {
			t.Errorf("%s: %d records are left, and the log says %q", what, n, said)
		}
	}
}

// The clock was right once and goes wrong later, while the same clean-up runs.
func TestAClockThatGoesWrongLater(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Pool(t)
	s := store.New(pool)
	u, err := s.UpsertUser(ctx, store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "s", TenantName: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	write := func() {
		t.Helper()
		if err := s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO audit_chains (tenant_id) SELECT id FROM tenants ON CONFLICT DO NOTHING;
				INSERT INTO audit_records SELECT tenant_id, last_seq + 1, now() - interval '8 days', 'u', '', '', '', '', 't', NULL,
				       'allowed', '', 'ok', 0, 0, '', last_hash, repeat('a', 64) FROM audit_chains`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	left := func() (n int) {
		t.Helper()
		if err := s.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM audit_records`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var wrong atomic.Bool
	clock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		at := time.Now()
		if wrong.Load() {
			at = at.Add(-8 * 24 * time.Hour)
		}
		w.Header().Set("Date", at.UTC().Format(http.TimeFormat))
	}))
	defer clock.Close()
	var log lockedBuffer
	a := testApp(t, testConfig("postgres://u@127.0.0.1:1/d"))
	a.pool.Close()
	a.pool, a.log = pool, slog.New(slog.NewTextHandler(&log, nil))
	a.entra, a.google, a.cleanUpEvery = &auth.EntraConfig{Authority: clock.URL}, nil, 5*time.Millisecond
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); a.cleanUp(ctx) }()
	defer func() { cancel(); <-done }()
	// until waits for more of these lines than there are now.
	until := func(what string, more int) {
		t.Helper()
		want := strings.Count(log.String(), what) + more
		for end := time.Now().Add(10 * time.Second); strings.Count(log.String(), what) < want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no line %q in %s", what, log.String())
			}
		}
	}
	const deleted, not = "deleted=1", "nothing old was deleted"
	write()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(log.String(), deleted); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the right clock deletes nothing: %s", log.String())
		}
	}
	wrong.Store(true)
	until(not, 2) // a round that began with the right clock is over
	write()
	until(not, 2)
	if n := left(); n != 1 {
		t.Errorf("after the clock went wrong %d records are left: %s", n, log.String())
	}
}
