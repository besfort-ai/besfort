package people_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/store"
)

type fixture struct {
	pool   *pgxpool.Pool
	owner  *pgxpool.Pool // with the role that owns the tables
	st     *store.Store
	trail  *audit.Log
	people *people.People
}

func setup(t *testing.T) *fixture {
	t.Helper()
	pool, owner := dbtest.Pools(t)
	st := store.New(pool)
	trail := audit.New(st)
	return &fixture{pool, owner, st, trail, people.New(st, trail)}
}

func (f *fixture) signIn(t *testing.T, org, name string) store.User {
	t.Helper()
	u, err := f.st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: org, Subject: name, Email: name + "@" + org, Name: name, TenantName: org})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// people is "name role" for everybody, with a minus for those who were removed.
func (f *fixture) now(t *testing.T, tenantID string) (all []string) {
	t.Helper()
	list, err := f.people.List(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		s := p.Name + " " + p.Role
		if p.Removed {
			s = "-" + s
		}
		all = append(all, s)
	}
	return all
}

func (f *fixture) changes(t *testing.T, tenantID string) []audit.Record {
	t.Helper()
	r, _, err := f.trail.List(t.Context(), tenantID, audit.Filter{Kind: "changes"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.trail.Verify(t.Context(), tenantID); err != nil {
		t.Errorf("the chain: %v", err)
	}
	return r
}

func TestRolesAndRemoval(t *testing.T) {
	f := setup(t)
	ann, bob, eve := f.signIn(t, "acme", "ann"), f.signIn(t, "acme", "bob"), f.signIn(t, "globex", "eve")
	token, _, err := f.st.CreateSession(t.Context(), bob)
	if err != nil {
		t.Fatal(err)
	}
	ctx, admin, viewer := t.Context(), store.Admin, store.Viewer
	for i, step := range []struct {
		do     func() error
		want   error
		people []string // of acme, after it
		record string   // of the change
	}{
		{func() error { return f.people.SetRole(ctx, bob, bob.ID, admin) }, people.ErrNotAdmin, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.Remove(ctx, bob, ann.ID) }, people.ErrNotAdmin, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SetRole(ctx, ann, ann.ID, viewer) }, people.ErrLastAdmin, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.Remove(ctx, ann, ann.ID) }, people.ErrLastAdmin, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.Remove(ctx, ann, eve.ID) }, people.ErrNoPerson, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SetRole(ctx, eve, bob.ID, admin) }, people.ErrNoPerson, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SetRole(ctx, ann, "no id", admin) }, people.ErrNoPerson, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SetRole(ctx, ann, bob.ID, viewer) }, nil, []string{"ann admin", "bob viewer"}, ""}, // as before
		{func() error { return f.people.SetRole(ctx, ann, bob.ID, admin) }, nil, []string{"ann admin", "bob admin"}, "role_changed viewer admin"},
		{func() error { return f.people.SetRole(ctx, ann, bob.ID, viewer) }, nil, []string{"ann admin", "bob viewer"}, "role_changed admin viewer"},
		{func() error { return f.people.SignOut(ctx, bob, ann.ID) }, people.ErrNotAdmin, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SignOut(ctx, eve, bob.ID) }, people.ErrNoPerson, []string{"ann admin", "bob viewer"}, ""},
		{func() error { return f.people.SignOut(ctx, ann, bob.ID) }, nil, []string{"ann admin", "bob viewer"}, "person_signed_out  "},
		{func() error { return f.people.SignOut(ctx, ann, bob.ID) }, nil, []string{"ann admin", "bob viewer"}, ""}, // signed in nowhere
		{func() error { return f.people.Remove(ctx, ann, bob.ID) }, nil, []string{"ann admin", "-bob viewer"}, "person_removed  "},
		{func() error { return f.people.SignOut(ctx, ann, bob.ID) }, people.ErrNoPerson, []string{"ann admin", "-bob viewer"}, ""},
		{func() error { return f.people.Remove(ctx, ann, bob.ID) }, nil, []string{"ann admin", "-bob viewer"}, ""},
		{func() error { return f.people.SetRole(ctx, ann, bob.ID, admin) }, people.ErrNoPerson, []string{"ann admin", "-bob viewer"}, ""},
	} {
		before := len(f.changes(t, ann.TenantID))
		if err := step.do(); !errors.Is(err, step.want) {
			t.Errorf("step %d: %v, want %v", i, err, step.want)
		}
		if got := f.now(t, ann.TenantID); !slices.Equal(got, step.people) {
			t.Errorf("step %d: %v, want %v", i, got, step.people)
		}
		r := f.changes(t, ann.TenantID)
		if step.record == "" {
			if len(r) != before {
				t.Errorf("step %d left a record: %+v", i, r[0])
			}
			continue
		}
		if len(r) != before+1 || r[0].Change+" "+r[0].From+" "+r[0].To != step.record || r[0].User != "ann" || r[0].UserID != ann.ID || r[0].Role != admin || r[0].Target != "bob" || r[0].TargetID != bob.ID {
			t.Errorf("step %d: %d records, the last %+v", i, len(r)-before, r[0])
		}
	}

	// The removed person is out at once and stays out, until an admin lets them in.
	if _, err := f.st.UserBySession(ctx, token); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the session of a removed person: %v", err)
	}
	late, _, err := f.st.CreateSession(ctx, bob) // of a sign-in that began before the removal
	if _, err2 := f.st.UserBySession(ctx, late); err != nil || !errors.Is(err2, store.ErrNotFound) {
		t.Errorf("a session that starts after the removal: %v %v", err, err2)
	}
	client := func(sql string) (n int64) { // an AI client that they allowed at the same moment
		if err := f.st.InTenant(ctx, ann.TenantID, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, bob.ID)
			n = tag.RowsAffected()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	client(`INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource) SELECT gen_random_uuid(), tenant_id, id, '', '', '', '' FROM users WHERE id = $1`)
	again := store.Identity{IdP: "dev", IdPTenantID: "acme", Subject: "bob", Name: "bob", TenantName: "acme"}
	if u, err := f.st.UpsertUser(ctx, again); !errors.Is(err, store.ErrRemoved) || u.ID != "" {
		t.Errorf("a removed person signs in: %+v %v", u, err)
	}
	if err := f.people.Restore(ctx, ann, bob.ID); err != nil {
		t.Fatal(err)
	}
	if u, err := f.st.UpsertUser(ctx, again); err != nil || u.ID != bob.ID || u.Role != viewer {
		t.Errorf("after they were let in again: %+v %v", u, err)
	}
	for _, old := range []string{token, late} {
		if _, err := f.st.UserBySession(ctx, old); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a session from before they were let in again is back: %v", err)
		}
	}
	if client(`DELETE FROM ai_connections WHERE user_id = $1`) != 0 {
		t.Error("an AI client from before they were let in again is back")
	}
	// An admin who was removed comes back as a viewer.
	for _, do := range []func() error{
		func() error { return f.people.SetRole(ctx, ann, bob.ID, admin) },
		func() error { return f.people.Remove(ctx, ann, bob.ID) },
		func() error { return f.people.Restore(ctx, ann, bob.ID) },
	} {
		if err := do(); err != nil {
			t.Fatal(err)
		}
	}
	if got, r := f.now(t, ann.TenantID), f.changes(t, ann.TenantID)[0]; !slices.Equal(got, []string{"ann admin", "bob viewer"}) || r.Change != audit.PersonRestored || r.Target != "bob" {
		t.Errorf("a former admin is back: %v %+v", got, r)
	}
	if got := f.now(t, eve.TenantID); !slices.Equal(got, []string{"eve admin"}) || len(f.changes(t, eve.TenantID)) != 0 {
		t.Errorf("the other organization: %v", got)
	}

	// A word like "token" hides what stands after it in other texts, but a name stays.
	if err := f.people.SetRole(ctx, ann, f.signIn(t, "acme", "Token Miller").ID, admin); err != nil || f.changes(t, ann.TenantID)[0].Target != "Token Miller" {
		t.Errorf("the record of a person with an odd name: %v %+v", err, f.changes(t, ann.TenantID)[0])
	}
}

// Two admins remove each other at the same moment. One of them stays.
func TestTwoAdminsRemoveEachOther(t *testing.T) {
	f := setup(t)
	for i := range 10 {
		org := string(rune('a' + i))
		ann, bob := f.signIn(t, org, "ann"), f.signIn(t, org, "bob")
		if err := f.people.SetRole(t.Context(), ann, bob.ID, store.Admin); err != nil {
			t.Fatal(err)
		}
		do := f.people.Remove
		if i%2 == 1 {
			do = func(ctx context.Context, by store.User, id string) error {
				return f.people.SetRole(ctx, by, id, store.Viewer)
			}
		}
		var errs [2]error
		var wg sync.WaitGroup
		wg.Go(func() { errs[0] = do(t.Context(), ann, bob.ID) })
		wg.Go(func() { errs[1] = do(t.Context(), bob, ann.ID) })
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs[:]...), people.ErrNotAdmin) {
			t.Errorf("%v and %v", errs[0], errs[1])
		}
		if n := len(f.changes(t, ann.TenantID)); n != 2 {
			t.Errorf("%d records, want one for each change that happened", n)
		}
	}
}

// Without a record there is no change.
func TestNoChangeWithoutARecord(t *testing.T) {
	f := setup(t)
	ann, bob, sam := f.signIn(t, "acme", "ann"), f.signIn(t, "acme", "bob"), f.signIn(t, "acme", "sam")
	token, _, err := f.st.CreateSession(t.Context(), bob)
	if err == nil {
		err = f.people.Remove(t.Context(), ann, sam.ID)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Exec(t.Context(), `ALTER TABLE audit_records RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"role":   f.people.SetRole(t.Context(), ann, bob.ID, store.Admin),
		"remove": f.people.Remove(t.Context(), ann, bob.ID),
		"let in": f.people.Restore(t.Context(), ann, sam.ID),
	} {
		if err == nil {
			t.Errorf("%s worked without a record", name)
		}
	}
	if got := f.now(t, ann.TenantID); !slices.Equal(got, []string{"ann admin", "bob viewer", "-sam viewer"}) {
		t.Errorf("changed all the same: %v", got)
	}
	if _, err := f.st.UserBySession(t.Context(), token); err != nil {
		t.Errorf("the session is gone all the same: %v", err)
	}
}

// The code of an admin who is no admin any more connects nothing, also when they asked for it at
// the same moment, so that it was written after the change.
func TestTheCodeOfAFormerAdmin(t *testing.T) {
	f := setup(t)
	hub, err := relays.New(t.Context(), f.st, f.trail, "http://localhost", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ann, bob := f.signIn(t, "acme", "ann"), f.signIn(t, "acme", "bob")
	// Whoever is signed out everywhere may have lost a computer, and with it a code that still waits.
	for i, end := range []func() error{
		func() error { _, err := f.st.EndSignIns(t.Context(), ann, "this one"); return err },
		func() error { return f.people.SignOut(t.Context(), bob, ann.ID) },
	} {
		if err := f.people.SetRole(t.Context(), ann, bob.ID, store.Admin); err != nil {
			t.Fatal(err)
		}
		if _, err := newCode(t, hub, f.st, ann); err != nil {
			t.Fatal(err)
		}
		if err := end(); err != nil {
			t.Fatal(err)
		}
		if s, err := hub.Status(t.Context(), ann.TenantID); err != nil || !s.CodeUntil.IsZero() {
			t.Errorf("sign-out %d: the code from before still waits: %+v %v", i, s, err)
		}
		// The code of a colleague stays.
		if _, err := newCode(t, hub, f.st, bob); err != nil {
			t.Fatal(err)
		}
		if err := end(); err != nil {
			t.Fatal(err)
		}
		if s, err := hub.Status(t.Context(), ann.TenantID); err != nil || s.CodeUntil.IsZero() {
			t.Errorf("sign-out %d: the code of somebody else is gone: %+v %v", i, s, err)
		}
	}
	// A code that waits alone, because ann signed out herself, is a change with a record too.
	token, _, err := f.st.CreateSession(t.Context(), ann)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.NewCode(t.Context(), ann, token); err != nil {
		t.Fatal(err)
	}
	if err := f.st.RevokeSession(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	for i, more := range []int{1, 0} { // the second time there is nothing to end
		before := len(f.changes(t, ann.TenantID))
		if err := f.people.SignOut(t.Context(), bob, ann.ID); err != nil {
			t.Fatal(err)
		}
		if n := len(f.changes(t, ann.TenantID)) - before; n != more {
			t.Errorf("sign-out %d with only a code: %d records, want %d", i, n, more)
		}
	}
	if _, err := hub.NewCode(t.Context(), ann, token); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a code after the sign-out: %v", err)
	}
	// A code that ran out unused is nothing to end either.
	if token, _, err = f.st.CreateSession(t.Context(), ann); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.NewCode(t.Context(), ann, token); err != nil {
		t.Fatal(err)
	}
	if err := f.st.RevokeSession(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	if err := f.st.InTenant(t.Context(), ann.TenantID, func(tx pgx.Tx) error {
		done, err := tx.Exec(t.Context(), `UPDATE relay_codes SET expires_at = now() - interval '1 second'`)
		if err == nil && done.RowsAffected() != 1 {
			t.Errorf("%d codes ran out, want 1", done.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before := len(f.changes(t, ann.TenantID))
	if err := f.people.SignOut(t.Context(), bob, ann.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(f.changes(t, ann.TenantID)) - before; n != 0 {
		t.Errorf("a sign-out with only a code that ran out left %d records", n)
	}
	for _, end := range []func() error{
		func() error { return f.people.SetRole(t.Context(), ann, bob.ID, store.Viewer) },
		func() error { return f.people.Remove(t.Context(), ann, bob.ID) },
	} {
		if err := f.people.SetRole(t.Context(), ann, bob.ID, store.Admin); err != nil {
			t.Fatal(err)
		}
		if _, err := newCode(t, hub, f.st, bob); err != nil {
			t.Fatal(err)
		}
		if err := end(); err != nil {
			t.Fatal(err)
		}
		if s, err := hub.Status(t.Context(), ann.TenantID); err != nil || !s.CodeUntil.IsZero() {
			t.Errorf("the code from before still waits: %+v %v", s, err)
		}
		late, err := newCode(t, hub, f.st, bob)
		if err != nil {
			t.Fatal(err)
		}
		if id, err := hub.Enroll(t.Context(), late, make([]byte, ed25519.PublicKeySize), "their own"); !errors.Is(err, link.ErrBadCode) {
			t.Errorf("a relay got in with the code of %v: %q %v", f.now(t, ann.TenantID), id, err)
		}
	}
}

// A lost computer keeps asking for codes while its sign-in ends. None of them may be left, or it could
// connect a relay of its own afterwards.
func TestNoCodeOutlivesTheSignIn(t *testing.T) {
	f := setup(t)
	hub, err := relays.New(t.Context(), f.st, f.trail, "http://localhost", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ann, bob := f.signIn(t, "acme", "ann"), f.signIn(t, "acme", "bob")
	if err := f.people.SetRole(t.Context(), ann, bob.ID, store.Admin); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second) // or a code that is always given out would let this run forever
	defer cancel()
	for round := range 12 {
		lost, _, err := f.st.CreateSession(t.Context(), ann)
		if err != nil {
			t.Fatal(err)
		}
		var some, all sync.WaitGroup
		some.Add(4)
		for range 4 {
			all.Go(func() {
				var first sync.Once
				defer first.Do(some.Done)
				for {
					_, err := hub.NewCode(ctx, ann, lost)
					if errors.Is(err, store.ErrNotFound) {
						return
					}
					if err != nil {
						t.Error(err)
						return
					}
					first.Do(some.Done)
				}
			})
		}
		some.Wait() // each has a code by now, and goes on
		if round%2 == 0 {
			_, err = f.st.EndSignIns(t.Context(), ann, "this one")
		} else {
			err = f.people.SignOut(t.Context(), bob, ann.ID)
		}
		if err != nil {
			t.Error(err)
		}
		all.Wait()
		if s, err := hub.Status(t.Context(), ann.TenantID); err != nil || !s.CodeUntil.IsZero() {
			t.Fatalf("round %d: a code waits after the sign-out: %+v %v", round, s, err)
		}
	}
}

// newCode asks for a code in a browser of its own.
func newCode(t *testing.T, hub *relays.Hub, st *store.Store, u store.User) (string, error) {
	t.Helper()
	token, _, err := st.CreateSession(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return hub.NewCode(t.Context(), u, token)
}
