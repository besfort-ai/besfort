package names_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/store"
)

// The changes of two admins at the same moment wait for each other: the last one counts, and each record goes on where
// the one before ended.
func TestTwoAdminsAtOnce(t *testing.T) {
	pool, owner := dbtest.Pools(t)
	st := store.New(pool)
	trail := audit.New(st)
	n := names.New(st, trail)
	var admins []store.User
	for _, name := range []string{"alice", "bob"} {
		u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: "a.example", Subject: name, Email: name + "@a.example", Name: name, TenantName: "a.example"})
		if err != nil {
			t.Fatal(err)
		}
		admins = append(admins, u)
	}
	if err := store.New(owner).InTenant(t.Context(), admins[0].TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE users SET role = $1`, store.Admin)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			by := admins[i%2]
			if err := n.Set(t.Context(), by, names.Name{Device: "fw1", Name: fmt.Sprintf("%s %d", by.DisplayName, i)}, nil); err != nil {
				t.Errorf("%s: %v", by.DisplayName, err)
			}
		})
	}
	wg.Wait()
	records, _, err := trail.List(t.Context(), admins[0].TenantID, audit.Filter{})
	if err != nil || len(records) != 20 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	before := "no name"
	for _, r := range slices.Backward(records) { // the oldest first
		if r.From != before || !strings.HasPrefix(r.To, `"`+r.User+" ") {
			t.Errorf("a change by %s from %s to %s, after %s", r.User, r.From, r.To, before)
		}
		before = r.To
	}
	if all, err := n.All(t.Context(), admins[1].TenantID); err != nil || len(all) != 1 || `"`+all["fw1"].Name+`"` != before {
		t.Errorf("stored is %+v, and the last record says %s: %v", all, before, err)
	}
}

func TestNames(t *testing.T) {
	pool, _ := dbtest.Pools(t)
	st := store.New(pool)
	trail := audit.New(st)
	n := names.New(st, trail)
	signIn := func(org, name string) store.User {
		u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: org, Subject: name, Email: name + "@" + org, Name: name, TenantName: org})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob, olga := signIn("a.example", "alice"), signIn("a.example", "bob"), signIn("b.example", "olga")
	all := func(u store.User) map[string]names.Name {
		t.Helper()
		all, err := n.All(t.Context(), u.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	set := func(u store.User, device, name, note string) {
		t.Helper()
		if err := n.Set(t.Context(), u, names.Name{Device: device, Name: name, Note: note}, nil); err != nil {
			t.Fatalf("%s: %v", device, err)
		}
	}
	if err := n.Set(t.Context(), bob, names.Name{Device: "fw1", Name: "x"}, nil); !errors.Is(err, audit.ErrNotAdmin) {
		t.Errorf("a viewer: %v", err)
	}
	for what, bad := range map[string]names.Name{
		"no device": {Name: "x"}, "a long device": {Device: strings.Repeat("a", 201), Name: "x"}, "a long name": {Device: "fw1", Name: strings.Repeat("ä", names.MaxName+1)},
		"a long note": {Device: "fw1", Note: strings.Repeat("ä", names.MaxNote+1)}, "a zero character": {Device: "fw1", Name: "a\x00"}, "a hidden character": {Device: "fw1", Name: "a\u202eb"},
		"a hidden character in the note": {Device: "fw1", Note: "a\u200bb"}, "no text": {Device: "fw1", Name: "\xff"},
	} {
		if err := n.Set(t.Context(), alice, bad, nil); !errors.Is(err, names.ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, r := range "\u3164\u115f\u1160\uffa0\u2800\u034f\ufe00\U000e0100\u17b4\u180b\u00ad" {
		if err := n.Set(t.Context(), alice, names.Name{Device: "fw1", Name: "fw2" + string(r)}, nil); !errors.Is(err, names.ErrInvalid) {
			t.Errorf("%U: %v", r, err)
		}
	}
	if len(all(alice)) != 0 {
		t.Errorf("stored although refused: %v", all(alice))
	}

	set(alice, "fw1", "  Main \t office\u00a0\ufe0f", "Ask Kim\nfirst")
	set(olga, "fw1", "Other", "")
	want := names.Name{Device: "fw1", Name: "Main office", Note: "Ask Kim first"}
	if got := all(alice); len(got) != 1 || got["fw1"] != want {
		t.Errorf("stored: %+v", got)
	}
	set(alice, "fw1", "Main office", "Ask Kim first") // nothing changes, so no record
	set(alice, "fw1", "Main office", "Ask Lee first")
	set(alice, "fw1", "", "Ask Lee first")
	set(alice, "fw1", "password=Hunter2-canary", "")
	set(alice, "fw1", " ", "")
	set(alice, "fw1", "", "")
	if got := all(alice); len(got) != 0 || all(olga)["fw1"].Name != "Other" {
		t.Errorf("after removing it: %+v, the other organization has %+v", got, all(olga))
	}
	records, _, err := trail.List(t.Context(), alice.TenantID, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range records {
		if r.Change == audit.DeviceNamed {
			got = append(got, r.User+" "+r.Target+": "+r.From+" > "+r.To)
		}
		if text := fmt.Sprint(r); strings.Contains(text, "Kim") || strings.Contains(text, "Lee") || strings.Contains(text, "canary") {
			t.Errorf("a record holds the note or something like a password: %s", text)
		}
	}
	hidden := `"password=[removed: secret]`
	for i, want := range []string{"alice fw1: " + hidden + " > no name", "alice fw1: no name, with a note > " + hidden, `alice fw1: "Main office", with a note > no name, with a note`,
		`alice fw1: "Main office", with a note > "Main office", with another note`, `alice fw1: no name > "Main office", with a note`} {
		if i >= len(got) || got[i] != want {
			t.Errorf("record %d is not %q: %q", i, want, got)
		}
	}
	if len(got) != 5 {
		t.Errorf("%d records", len(got))
	}

	// When there are too many, the oldest without a device makes room.
	if err := st.InTenant(t.Context(), alice.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO device_names (tenant_id, device, name, note, changed_at)
			SELECT $1, 'old' || i, 'x', '', now() - interval '1 hour' * (5000 - i) FROM generate_series(1, $2::int) i`, alice.TenantID, names.MaxStored)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := n.Set(t.Context(), alice, names.Name{Device: "new", Name: "New"}, []string{"new", "old1", "old2"}); err != nil {
		t.Fatal(err)
	}
	now := all(alice)
	if _, there := now["old3"]; there || len(now) != names.MaxStored || now["old1"].Name == "" || now["old4"].Name == "" || now["new"].Name != "New" {
		t.Errorf("%d are stored, old3 is there: %t", len(now), there)
	}
	set(alice, "old5", "y", "")
	if got := len(all(alice)); got != names.MaxStored {
		t.Errorf("a change of one that is there leaves %d", got)
	}
}
