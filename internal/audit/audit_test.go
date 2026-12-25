package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

type fixture struct {
	pool *pgxpool.Pool
	s    *store.Store
	own  *store.Store // with the role that owns the tables
	log  *audit.Log
	a, b string // two organizations
}

func setup(t *testing.T) fixture {
	t.Helper()
	pool, owner := dbtest.Pools(t)
	s := store.New(pool)
	return fixture{pool: pool, s: s, own: store.New(owner), log: audit.New(s), a: organization(t, s, "acme"), b: organization(t, s, "globex")}
}

func organization(t *testing.T, s *store.Store, name string) string {
	t.Helper()
	u, err := s.UpsertUser(context.Background(), store.Identity{IdP: "dev", IdPTenantID: name, Subject: "s", Email: "s@" + name, Name: "s", TenantName: name})
	if err != nil {
		t.Fatal(err)
	}
	return u.TenantID
}

func call() audit.Call {
	return audit.Call{
		UserID: "u1", User: "alice@acme.example", Client: "claude-ai 1.0", Relay: "office", Device: "fw1",
		Tool: "fortigate_list_policies", Args: json.RawMessage(`{"limit": 1.50e1, "name": "Zürich <b>"}`),
		Decision: audit.Allowed, Outcome: audit.OK, Duration: 12 * time.Millisecond, Result: []byte(`{}`),
		Role: "viewer", ConnectionID: "connection-7", RelayVersion: "v0.9.1", Access: "read",
	}
}

func (f fixture) add(t *testing.T, l *audit.Log, tenant string, n int) (last audit.Record) {
	t.Helper()
	for range n {
		r, err := l.Append(context.Background(), tenant, call())
		if err != nil {
			t.Fatal(err)
		}
		last = r
	}
	return last
}

// exec runs sql as the role that owns the tables.
func (f fixture) exec(tenant, sql string, args ...any) error {
	return exec(f.own, tenant, sql, args...)
}

func exec(s *store.Store, tenant, sql string, args ...any) error {
	return s.InTenant(context.Background(), tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	})
}

// row returns an organization's only record as the database holds it.
func (f fixture) row(t *testing.T, tenant string) (row string) {
	t.Helper()
	if err := f.s.InTenant(context.Background(), tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT string_agg(r::text, ' ') FROM audit_records r`).Scan(&row)
	}); err != nil {
		t.Fatal(err)
	}
	return row
}

// parts are sizes for the parts of a check. No size may miss a break or see one that isn't there.
var parts = []int{1, 2, 3, 5000}

func (f fixture) intact(t *testing.T, tenant string, want int64) {
	t.Helper()
	for _, part := range parts {
		if n, err := f.log.Parts(part).Verify(context.Background(), tenant); err != nil || n != want {
			t.Fatalf("Verify = %d, %v; want %d intact records, %d at a time", n, err, want, part)
		}
	}
}

func (f fixture) brokenAt(t *testing.T, tenant string, seq int64) {
	t.Helper()
	for _, part := range parts {
		_, err := f.log.Parts(part).Verify(context.Background(), tenant)
		var b *audit.BrokenError
		if !errors.As(err, &b) || b.Seq != seq {
			t.Fatalf("Verify = %v; want record %d broken, %d at a time", err, seq, part)
		}
	}
}

func TestRecordHoldsTheCallButNotTheResult(t *testing.T) {
	f := setup(t)
	c := call()
	c.Result = []byte(`{"name":"result-canary"}`)
	r, err := f.log.Append(context.Background(), strings.ToUpper(f.a), c)
	if err != nil {
		t.Fatal(err)
	}
	if r.Seq != 1 || r.PrevHash != audit.Genesis || r.ResultBytes != 24 || len(r.ResultSHA256) != 64 || r.DurationMS != 12 {
		t.Fatalf("record %+v", r)
	}
	row := f.row(t, f.a)
	for _, want := range []string{"u1", "alice@acme.example", "claude-ai 1.0", "office", "fw1", "fortigate_list_policies", `limit"":15`, "allowed", "ok", r.ResultSHA256, "viewer", "connection-7", "v0.9.1", "read"} {
		if !strings.Contains(row, want) {
			t.Errorf("%q is not in the row %s", want, row)
		}
	}
	if strings.Contains(row, "canary") {
		t.Error("the result itself was stored")
	}
	f.intact(t, f.a, 1)
}

// testdata/earlier.json was written by a version whose records had no connection, role, access
// and version of the relay.
func TestRecordsOfAnEarlierVersionStillCheckOut(t *testing.T) {
	f := setup(t)
	data, err := os.ReadFile("testdata/earlier.json")
	if err != nil {
		t.Fatal(err)
	}
	var r audit.Record
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO tenants (id, name, idp, idp_tenant_id) VALUES ($1, 'old', 'dev', 'old')`, r.Organization); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(r.Organization, `
		WITH chain AS (INSERT INTO audit_chains (tenant_id) VALUES ($1) RETURNING tenant_id)
		INSERT INTO audit_records (tenant_id, seq, time, user_id, user_name, client, relay, device, tool, args, decision, reason, outcome,
			duration_ms, result_bytes, result_sha256, prev_hash, hash)
		SELECT tenant_id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18 FROM chain`,
		r.Organization, r.Seq, r.Time, r.UserID, r.User, r.Client, r.Relay, r.Device, r.Tool, r.Args, r.Decision, r.Reason, r.Outcome,
		r.DurationMS, r.ResultBytes, r.ResultSHA256, r.PrevHash, r.Hash); err != nil {
		t.Fatal(err)
	}
	f.intact(t, r.Organization, 1)
	f.add(t, f.log, r.Organization, 1)
	f.intact(t, r.Organization, 2)
	// Nor can one of the new fields be filled in later.
	if err := f.exec(r.Organization, `ALTER TABLE audit_records DISABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(r.Organization, `UPDATE audit_records SET role = 'owner' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	f.brokenAt(t, r.Organization, 1)
}

func TestManyWritersMakeOneChain(t *testing.T) {
	f := setup(t)
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if _, err := f.log.Append(context.Background(), f.a, call()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	f.intact(t, f.a, 200)
	var n, lo, hi, prevs int64
	err := f.s.InTenant(context.Background(), f.a, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*), min(seq), max(seq), count(DISTINCT prev_hash) FROM audit_records`).Scan(&n, &lo, &hi, &prevs)
	})
	if err != nil || n != 200 || lo != 1 || hi != 200 || prevs != 200 {
		t.Fatalf("%d records from %d to %d with %d predecessors, %v", n, lo, hi, prevs, err)
	}
}

func TestDatabaseRefusesChanges(t *testing.T) {
	f := setup(t)
	f.add(t, f.log.Aged(7*24*time.Hour-time.Minute), f.a, 3) // just too young for the clean-up
	f.add(t, f.log.Aged(8*24*time.Hour), f.b, 2)             // old enough
	copyOf := func(seq, prev string) string {
		return `INSERT INTO audit_records SELECT tenant_id, ` + seq + `, time, user_id, user_name, client, relay, device, tool, args,
			decision, reason, outcome, duration_ms, result_bytes, result_sha256, ` + prev + `, repeat('a', 64) FROM audit_records WHERE seq = 3`
	}
	for name, x := range map[string]struct{ tenant, sql string }{
		"change":                     {f.a, `UPDATE audit_records SET tool = 'x' WHERE seq = 2`},
		"change nothing":             {f.a, `UPDATE audit_records SET tool = tool`},
		"delete":                     {f.a, `DELETE FROM audit_records WHERE seq = 3`},
		"delete old, no clean-up":    {f.b, `DELETE FROM audit_records WHERE seq = 1`},
		"truncate":                   {f.a, `TRUNCATE audit_records`},
		"truncate with the tenants":  {f.a, `TRUNCATE tenants CASCADE`},
		"delete the organization":    {f.a, `DELETE FROM tenants WHERE id = current_setting('besfort.tenant_id')::uuid`},
		"cut a young record":         {f.a, `UPDATE audit_chains SET cut_seq = 1, cut_hash = (SELECT hash FROM audit_records WHERE seq = 1)`},
		"cut with a wrong hash":      {f.b, `UPDATE audit_chains SET cut_seq = 1, cut_hash = repeat('a', 64)`},
		"cut past the end":           {f.b, `UPDATE audit_chains SET cut_seq = 9`},
		"shorten the chain":          {f.a, `UPDATE audit_chains SET last_seq = 2, last_hash = (SELECT hash FROM audit_records WHERE seq = 2)`},
		"move the end without a row": {f.a, `UPDATE audit_chains SET last_seq = 4`},
		"delete the chain's entry":   {f.a, `DELETE FROM audit_chains`},
		"truncate the entries":       {f.a, `TRUNCATE audit_chains`},
		"leave a gap":                {f.a, copyOf("5", "hash")},
		"wrong predecessor":          {f.a, copyOf("4", "prev_hash")},
		"stand-in for the records": {f.a, `CREATE TEMP TABLE audit_records AS SELECT tenant_id, seq, hash, time - interval '9 days' AS time FROM audit_records;
			UPDATE audit_chains SET cut_seq = 1, cut_hash = (SELECT hash FROM audit_records WHERE seq = 1)`},
		"stand-in for the entries": {f.a, `CREATE TEMP TABLE audit_chains AS SELECT tenant_id, 9 AS cut_seq FROM audit_chains; DELETE FROM audit_records WHERE seq = 3`},
		"start in the middle":      {organization(t, f.s, "new"), `INSERT INTO audit_chains (tenant_id, last_seq) SELECT id, 5 FROM tenants WHERE name = 'new'`},
		"same number twice":        {f.a, copyOf("3", "prev_hash")},
	} {
		if err := f.exec(x.tenant, x.sql); err == nil {
			t.Errorf("%s: the database allowed it", name)
		}
		if err := exec(f.s, x.tenant, x.sql); err == nil {
			t.Errorf("%s: the database allowed it to the app", name)
		}
	}
	// The app cannot take the protection away either.
	for _, sql := range []string{
		`ALTER TABLE audit_records DISABLE TRIGGER USER`,
		`DROP TRIGGER audit_update ON audit_records`,
		`CREATE TRIGGER skip BEFORE INSERT ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_refuse()`,
		`CREATE RULE skip AS ON INSERT TO audit_records DO INSTEAD NOTHING`,
		`SET LOCAL session_replication_role = replica`,
		`ALTER TABLE audit_records NO FORCE ROW LEVEL SECURITY`,
		`ALTER TABLE audit_records DISABLE ROW LEVEL SECURITY`,
		`DROP POLICY audit_records_by_tenant ON audit_records`,
		`CREATE POLICY everybody ON audit_records USING (true)`,
		`CREATE OR REPLACE FUNCTION audit_refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'`,
		`ALTER FUNCTION audit_refuse() SET search_path = pg_temp`,
		`DROP FUNCTION audit_refuse() CASCADE`,
		`ALTER TABLE audit_records RENAME TO other`,
		`ALTER TABLE audit_records OWNER TO CURRENT_USER`,
		`DROP TABLE audit_records`,
		`DO $$ BEGIN EXECUTE format('DROP SCHEMA %I CASCADE', current_schema()); END $$`,
		`CREATE TABLE another (id int)`,
		`DELETE FROM goose_db_version`,
	} {
		err := exec(f.s, f.a, sql)
		if e, ok := errors.AsType[*pgconn.PgError](err); !ok || e.Code != "42501" { // no right to do it
			t.Errorf("%s: %v", sql, err)
		}
	}
	f.intact(t, f.a, 3)
	f.intact(t, f.b, 2)
}

func TestVerifyFindsChangesMadeWithTheTriggersOff(t *testing.T) {
	const off = `ALTER TABLE audit_records DISABLE TRIGGER USER; ALTER TABLE audit_chains DISABLE TRIGGER USER; `
	const on = `; ALTER TABLE audit_records ENABLE TRIGGER USER; ALTER TABLE audit_chains ENABLE TRIGGER USER`
	f := setup(t)
	type change struct {
		sql string
		seq int64
	}
	changes := map[string]change{
		"endless time":                 {sql: `UPDATE audit_records SET time = 'infinity' WHERE seq = 3`, seq: 3},
		"time without a start":         {sql: `UPDATE audit_records SET time = '-infinity' WHERE seq = 3`, seq: 3},
		"no arguments":                 {sql: `UPDATE audit_records SET args = NULL WHERE seq = 3`, seq: 3},
		"first of two":                 {sql: `UPDATE audit_records SET tool = 'x' WHERE seq IN (2, 4)`, seq: 2},
		"deleted first":                {sql: `DELETE FROM audit_records WHERE seq = 1`, seq: 1},
		"deleted middle":               {sql: `DELETE FROM audit_records WHERE seq = 3`, seq: 3},
		"deleted last":                 {sql: `DELETE FROM audit_records WHERE seq = 5`, seq: 5},
		"deleted all":                  {sql: `DELETE FROM audit_records`, seq: 1},
		"entry removed":                {sql: `DELETE FROM audit_chains`, seq: 1},
		"not cut":                      {sql: `UPDATE audit_chains SET cut_seq = 2, cut_hash = (SELECT hash FROM audit_records WHERE seq = 2)`, seq: 1},
		"entry moved back":             {sql: `UPDATE audit_chains SET last_seq = 4`, seq: 5},
		"added with the lowest number": {sql: `INSERT INTO audit_records SELECT (jsonb_populate_record(r, '{"seq": -9223372036854775808, "user_name": "mallory"}')).* FROM audit_records r WHERE seq = 3`, seq: math.MinInt64},
	}
	for column, value := range map[string]string{
		"time": "time - interval '1 ms'", "user_id": "'u2'", "user_name": "'mallory'", "client": "''", "relay": "'x'",
		"device": "'x'", "tool": "'x'", "args": `'{"limit":16}'`, "decision": "'denied'", "reason": "'x'", "outcome": "'error'",
		"change": "'ai_paused'", "target": "'x'", "target_id": "'x'", "changed_from": "'x'", "changed_to": "'x'",
		"duration_ms": "1", "result_bytes": "1", "result_sha256": "''", "prev_hash": "repeat('a', 64)", "hash": "repeat('a', 64)",
	} {
		changes[column] = change{`UPDATE audit_records SET ` + column + ` = ` + value + ` WHERE seq = 3`, 3}
	}
	for name, x := range changes {
		t.Run(name, func(t *testing.T) {
			tenant := organization(t, f.s, name)
			f.add(t, f.log, tenant, 5)
			f.intact(t, tenant, 5)
			if err := f.exec(tenant, off+x.sql+on); err != nil {
				t.Fatal(err)
			}
			f.brokenAt(t, tenant, x.seq)
		})
	}
	// With the hash calculated again only the link to the next record, or the end, shows it.
	for name, broken := range map[string]int64{"middle": 4, "last": 5} {
		tenant := organization(t, f.s, name)
		r := f.add(t, f.log, tenant, 3)
		if last := f.add(t, f.log, tenant, 2); name == "last" {
			r = last
		}
		r.Tool = "x"
		hash, err := r.Sum()
		if err != nil {
			t.Fatal(err)
		}
		if err := f.exec(tenant, off+`UPDATE audit_records SET tool = 'x', hash = '`+hash+`' WHERE seq = `+strconv.FormatInt(r.Seq, 10)+on); err != nil {
			t.Fatal(err)
		}
		f.brokenAt(t, tenant, broken)
	}
}

func TestOrganizationsAreKeptApart(t *testing.T) {
	f := setup(t)
	f.add(t, f.log, f.b, 3)
	ctx := context.Background()
	err := f.s.InTenant(ctx, f.a, func(tx pgx.Tx) error {
		for _, table := range []string{"audit_records", "audit_chains"} {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1 OR true`, f.b).Scan(&n); err != nil || n != 0 {
				t.Errorf("A sees %d rows of B in %s (%v)", n, table, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Writing: a new chain or record in B's name, from A.
	if err := f.exec(f.a, `INSERT INTO audit_chains (tenant_id) VALUES ($1)`, f.b); err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("A started a chain for B: %v", err)
	}
	err = f.exec(f.a, `INSERT INTO audit_records VALUES ($1, 4, now(), 'u', '', '', '', '', 't', NULL, 'allowed', '', 'ok', 0, 0, '', '', '')`, f.b)
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("A wrote a record for B: %v", err)
	}
	// Checking: A's own chain is empty, and B's cannot be reached from A's transaction.
	f.intact(t, f.a, 0)
	f.intact(t, f.b, 3)
	// Without an organization nothing is visible.
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_records`).Scan(&n); err != nil || n != 0 {
		t.Errorf("no organization set: %d records, %v", n, err)
	}
}

// A check in parts goes on while calls and the clean-up change the chain.
func TestACheckInParts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if n := f.log.Part(); n < 1000 || n > 10000 {
		t.Errorf("a part has %d records: too few take long, too many keep the database for one check", n)
	}
	two := f.log.Parts(2)
	var c audit.Check
	next := func(records, left int64, done bool) {
		t.Helper()
		if err := two.VerifyPart(ctx, f.a, &c); err != nil || c.Records != records || c.Left != left || c.Done != done {
			t.Fatalf("%d records, %d left, done: %v, %v; want %d, %d, %v", c.Records, c.Left, c.Done, err, records, left, done)
		}
	}
	next(0, 0, true) // nothing there yet
	f.add(t, f.log.Aged(9*24*time.Hour), f.a, 5)
	f.add(t, f.log, f.a, 2)
	next(2, 5, false)
	if n, err := f.log.Cut(ctx, f.a); err != nil || n != 5 { // past the place where the check is
		t.Fatalf("Cut = %d, %v", n, err)
	}
	f.add(t, f.log, f.a, 1)
	next(4, 1, false)
	gone, leave := context.WithCancel(ctx)
	leave()
	if err := two.VerifyPart(gone, f.a, &c); !errors.Is(err, context.Canceled) {
		t.Errorf("a part that nobody waits for: %v", err)
	}
	next(5, 0, true) // it went on where it was
	next(5, 0, true)
	f.add(t, f.log, f.a, 1)
	next(6, 0, true) // only what came since

	// What was changed behind the place is noticed by the next part, and the check stays before it.
	f.add(t, f.log, f.a, 2)
	if err := f.exec(f.a, `ALTER TABLE audit_records DISABLE TRIGGER USER; UPDATE audit_records SET tool = 'x' WHERE seq = 10; ALTER TABLE audit_records ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := two.VerifyPart(ctx, f.a, &c); err == nil || !strings.Contains(err.Error(), "record 10:") || c.Records != 6 {
			t.Errorf("a changed record: %v after %d records", err, c.Records)
		}
	}
	if err := f.exec(f.a, `ALTER TABLE audit_records DISABLE TRIGGER USER; ALTER TABLE audit_chains DISABLE TRIGGER USER; DELETE FROM audit_records; DELETE FROM audit_chains; ALTER TABLE audit_records ENABLE TRIGGER USER; ALTER TABLE audit_chains ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if err := two.VerifyPart(ctx, f.a, &c); err == nil {
		t.Error("the whole chain is gone, and the check says nothing")
	}
}

func TestCleanUpKeepsTheRestCheckable(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	day := 24 * time.Hour
	f.add(t, f.log.Aged(9*day), f.a, 2)
	cut := f.add(t, f.log.Aged(7*day+time.Minute), f.a, 1)
	f.add(t, f.log.Aged(7*day-time.Minute), f.a, 1)
	f.add(t, f.log, f.a, 2)
	f.add(t, f.log.Aged(9*day), f.b, 2)

	// Two at a time, so this takes several steps.
	if n, err := f.log.Batch(2).Cut(ctx, f.a); err != nil || n != 3 {
		t.Fatalf("Cut = %d, %v; want 3", n, err)
	}
	f.intact(t, f.a, 3)
	f.intact(t, f.b, 2) // untouched
	var seq int64
	var hash string
	err := f.s.InTenant(ctx, f.a, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT cut_seq, cut_hash FROM audit_chains`).Scan(&seq, &hash)
	})
	if err != nil || seq != cut.Seq || hash != cut.Hash {
		t.Fatalf("kept %d %s, %v; want %d %s", seq, hash, err, cut.Seq, cut.Hash)
	}
	if n, err := f.log.Cut(ctx, f.a); err != nil || n != 0 {
		t.Fatalf("second Cut = %d, %v", n, err)
	}
	if r := f.add(t, f.log, f.a, 1); r.Seq != 7 {
		t.Fatalf("the next record is %d, want 7", r.Seq)
	}
	f.intact(t, f.a, 4)

	// A chain can be cut to nothing and goes on after that.
	if n, err := f.log.Cut(ctx, f.b); err != nil || n != 2 {
		t.Fatalf("Cut = %d, %v; want 2", n, err)
	}
	f.intact(t, f.b, 0)
	if r := f.add(t, f.log, f.b, 1); r.Seq != 3 {
		t.Fatalf("the next record is %d, want 3", r.Seq)
	}
	f.intact(t, f.b, 1)
}

// Two servers may clean up at the same time.
func TestCleanUpsAtTheSameTime(t *testing.T) {
	f := setup(t)
	f.add(t, f.log.Aged(8*24*time.Hour), f.a, 20)
	f.add(t, f.log, f.a, 2)
	var total atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			n, err := f.log.Batch(3).Cut(context.Background(), f.a)
			if err != nil {
				t.Error(err)
			}
			total.Add(n)
		})
	}
	wg.Wait()
	if total.Load() != 20 {
		t.Errorf("deleted %d records, want 20", total.Load())
	}
	f.intact(t, f.a, 2)
}

// A gap does not keep old records from being cut, and shows until the ones after it are cut too.
func TestCleanUpOfABrokenChain(t *testing.T) {
	f := setup(t)
	f.add(t, f.log.Aged(8*24*time.Hour), f.a, 3)
	f.add(t, f.log, f.a, 2)
	if err := f.exec(f.a, `ALTER TABLE audit_records DISABLE TRIGGER USER; DELETE FROM audit_records WHERE seq = 3;
		ALTER TABLE audit_records ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if n, err := f.log.Cut(context.Background(), f.a); err != nil || n != 2 {
		t.Fatalf("Cut = %d, %v; want 2", n, err)
	}
	f.brokenAt(t, f.a, 3)
}

// Nobody may turn into somebody else because a name holds a word like "secret".
func TestNamesStayAsTheyAre(t *testing.T) {
	f := setup(t)
	c := call()
	c.UserID, c.User, c.Relay, c.Device, c.Tool = "secretary@acme.example", "Community Manager", "token ring", "pass 1", "read password policy"
	r, err := f.log.Append(context.Background(), f.a, c)
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{r.UserID, r.User, r.Relay, r.Device, r.Tool}; !slices.Equal(got, []string{c.UserID, c.User, c.Relay, c.Device, c.Tool}) {
		t.Errorf("stored %q", got)
	}
}

func TestNoRecordIsAnError(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for name, change := range map[string]func(*audit.Call){
		"no person":        func(c *audit.Call) { c.UserID = "" },
		"no tool":          func(c *audit.Call) { c.Tool = "" },
		"unknown decision": func(c *audit.Call) { c.Decision = "maybe" },
		"unknown outcome":  func(c *audit.Call) { c.Outcome = "" },
	} {
		c := call()
		change(&c)
		if r, err := f.log.Append(ctx, f.a, c); err == nil || r.Seq != 0 {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	for name, c := range map[string]audit.Change{"nobody did it": {What: audit.Paused}, "nothing changed": {UserID: "u"}} {
		if err := f.s.InTenant(ctx, f.a, func(tx pgx.Tx) error { return f.log.AppendChange(ctx, tx, f.a, c) }); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := f.log.Append(ctx, "00000000-0000-0000-0000-000000000000", call()); err == nil {
		t.Error("unknown organization: no error")
	}
	// A client that hangs up does not keep its call out of the records.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.log.Append(gone, f.a, call()); err != nil {
		t.Errorf("client gone: %v", err)
	}
	f.intact(t, f.a, 1)

	f.pool.Close()
	if r, err := f.log.Append(ctx, f.a, call()); err == nil || r.Seq != 0 {
		t.Errorf("no database: %+v, %v", r, err)
	}
}

func TestPlantedPasswordIsNotStored(t *testing.T) {
	f := setup(t)
	const planted = "Hunter2-canary"
	c := call()
	c.Args = json.RawMessage(`{"user":"admin","adminPassword":"` + planted + `","note":"login with password=` + planted + `",
		"steps":[{"name":"psk","value":"` + planted + `"},"set passwd ` + planted + `"],"url":"https://admin:` + planted + `@fw1/api"}`)
	c.Client = "tool --token=" + planted
	c.Reason = "Bearer " + planted
	r, err := f.log.Append(context.Background(), f.a, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.InTenant(t.Context(), f.a, func(tx pgx.Tx) error {
		return f.log.AppendChange(t.Context(), tx, f.a, audit.Change{UserID: "u", What: audit.ClientRemoved, Target: "tool --token=" + planted, Of: "Pat"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.InTenant(t.Context(), f.a, func(tx pgx.Tx) error {
		return f.log.AppendChange(t.Context(), tx, f.a, audit.Change{UserID: "u", What: audit.ClientLimits, Target: "laptop", From: "fw --token=" + planted, To: "password=" + planted})
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.InTenant(t.Context(), f.a, func(tx pgx.Tx) error {
		return f.log.AppendChange(t.Context(), tx, f.a, audit.Change{UserID: "u", What: audit.ClientDevices, Target: "laptop",
			DevicesBefore: []string{"fw --token=" + planted, "office"}, DevicesAfter: []string{"office", "password=" + planted}})
	}); err != nil {
		t.Fatal(err)
	}
	row := f.row(t, f.a)
	if strings.Contains(row, "canary") {
		t.Errorf("the password was stored: %s", row)
	}
	if !strings.Contains(row, "of Pat") {
		t.Errorf("nobody sees whose AI client it was: %s", row)
	}
	if !strings.Contains(string(r.Args), `"user":"admin"`) {
		t.Errorf("harmless arguments must stay: %s", r.Args)
	}
	f.intact(t, f.a, 4)
}

func TestOddTextStillGivesARecord(t *testing.T) {
	f := setup(t)
	for _, args := range []string{``, `null`, `{"a":"\u0000 \ud83d\ude00 \u2028"}`, `{"a":1,"a":2}`, `{"n":12345678901234567890}`, `{"n":1e999}`, `not json`, `"` + strings.Repeat("x", 5000) + `"`} {
		c := call()
		c.Args = json.RawMessage(args)
		c.Tool = "a\x00b\xff" + strings.Repeat("ü", 1000)
		if _, err := f.log.Append(context.Background(), f.a, c); err != nil {
			t.Errorf("%.40s: %v", args, err)
		}
	}
	f.intact(t, f.a, 8)
}

// The lines were written by the relay's own audit code.
func TestHashMatchesTheRelaysAuditFile(t *testing.T) {
	b, err := os.ReadFile("testdata/relay.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, line := range lines {
		if h, err := audit.Hash([]byte(line)); err != nil || !strings.HasSuffix(line, `"hash":"`+h+`"}`) {
			t.Errorf("Hash = %s, %v; the relay wrote %s", h, err, line)
		}
	}
}
