package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestMakeAdminWhenTheOnlyOneIsGone(t *testing.T) {
	pool, owner := dbtest.Pools(t)
	s := store.New(pool)
	trail := audit.New(s)
	run := func(who string) (string, error) {
		var out bytes.Buffer
		err := makeAdminIn(t.Context(), s, &out, who)
		return out.String(), err
	}
	if out, err := run("ann@example.com"); err == nil || !strings.Contains(err.Error(), "nobody has signed in yet") || out != "" {
		t.Errorf("an empty Besfort: %q %v", out, err)
	}
	signIn := func(org, subject, email string) store.User {
		u, err := s.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: org, Subject: subject, Email: email, Name: subject, TenantName: org})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	ann, bob := signIn("acme", "ann", "ann@example.com"), signIn("acme", "bob", "Bob@example.com")
	// The k of sam's address is the Kelvin sign, which looks the same. Tim has no address.
	sam := signIn("acme", "sam", "mi\u212ae@example.com")
	signIn("acme", "tim", "")
	gone, eve := signIn("acme", "gone", "gone@example.com"), signIn("globex", "eve\x1b[2J", "ann@example.com")
	if err := people.New(s, trail).Remove(t.Context(), ann, gone.ID); err != nil {
		t.Fatal(err)
	}
	// roles are those of acme and globex, and how many changes stand in the trail of acme.
	check := func(when, want string, changes int) {
		t.Helper()
		var roles []string
		for _, in := range []string{ann.TenantID, eve.TenantID} {
			list, err := people.New(s, trail).List(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range list {
				roles = append(roles, strings.TrimSuffix(p.Name, "\x1b[2J")+" "+p.Role)
			}
		}
		if got := strings.Join(roles, ", "); got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
		if n, err := trail.Verify(t.Context(), ann.TenantID); err != nil || n != int64(changes) {
			t.Errorf("%s: %d records, want %d, %v", when, n, changes, err)
		}
	}
	const before = "ann admin, bob viewer, sam viewer, tim viewer, gone viewer, eve admin"
	check("before", before, 1)

	for who, want := range map[string]string{
		"nobody@example.com": `nobody above has the address "nobody@example.com"`, "gone@example.com": "an admin removed them", gone.ID: "an admin removed them", "": "nobody above has",
		"mike@example.com": "nobody above has",
		"ann@example.com":  "2 people have this address",
	} {
		out, err := run(who)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(out, ann.ID) || !strings.Contains(out, eve.ID) || strings.Contains(out, gone.ID) || strings.Contains(out, "\x1b") {
			t.Errorf("%q: %v\n%s", who, err, out)
		}
		check(who, before, 1)
	}
	if out, _ := run("ann@example.com"); strings.Contains(out, bob.ID) {
		t.Errorf("somebody with another address is in the list: %s", out)
	}

	out, err := run(" bob@EXAMPLE.com ")
	if err != nil || !strings.HasPrefix(out, `"bob" ("Bob@example.com") is an admin of "acme" now.`) || !strings.Contains(out, "These are admins too") || !strings.Contains(out, ann.ID) || strings.Contains(out, eve.ID) {
		t.Errorf("%v\n%s", err, out)
	}
	if strings.Contains(out, sam.ID) {
		t.Errorf("a viewer is in the list of the admins: %s", out)
	}
	const after = "ann admin, bob admin, sam viewer, tim viewer, gone viewer, eve admin"
	check("after it", after, 2)
	list, _, err := trail.List(t.Context(), ann.TenantID, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if r := list[0]; r.Change != audit.RoleChanged || r.UserID != "server" || r.User != "Command on the server" || r.Role != "" || r.TargetID != bob.ID || r.Target != "bob" || r.From != store.Viewer || r.To != store.Admin {
		t.Errorf("the record: %+v", r)
	}
	if out, err := run(bob.ID); err != nil || !strings.Contains(out, "already. Nothing was changed.") {
		t.Errorf("a second time: %v\n%s", err, out)
	}
	check("a second time", after, 2)
	// Without a record there is no change, and the command does not say that there was one.
	if _, err := owner.Exec(t.Context(), `ALTER TABLE audit_records RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if out, err := run(sam.ID); err == nil || out != "" {
		t.Errorf("without a record: %v\n%s", err, out)
	}
	if _, err := owner.Exec(t.Context(), `ALTER TABLE away RENAME TO audit_records`); err != nil {
		t.Fatal(err)
	}
	check("without a record", after, 2)
	if _, err := owner.Exec(t.Context(), `ALTER TABLE tenants RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if out, err := run(sam.ID); err == nil || !strings.Contains(err.Error(), "start Besfort first") || out != "" {
		t.Errorf("before the first start: %v\n%s", err, out)
	}
	if _, err := owner.Exec(t.Context(), `ALTER TABLE away RENAME TO tenants`); err != nil {
		t.Fatal(err)
	}
	// They have the rights at once, also to remove the one who left.
	if err := people.New(s, trail).Remove(t.Context(), bob, ann.ID); err != nil {
		t.Errorf("the new admin: %v", err)
	}
}
