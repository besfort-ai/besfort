package findings_test

import (
	"crypto/md5"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/store"
)

// fp is a fingerprint in the form that a relay sends.
func fp(of string) string { return fmt.Sprintf("%x", md5.Sum([]byte(of))) }

func TestAccept(t *testing.T) {
	pool, _ := dbtest.Pools(t)
	st := store.New(pool)
	trail := audit.New(st)
	f := findings.New(st, trail)
	signIn := func(org, name string) store.User {
		u, err := st.UpsertUser(t.Context(), store.Identity{IdP: "dev", IdPTenantID: org, Subject: name, Email: name + "@" + org, Name: name, TenantName: org})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob, other := signIn("a.example", "alice"), signIn("a.example", "bob"), signIn("b.example", "olga")
	list := func(u store.User, device string) []findings.Listed {
		t.Helper()
		all, err := f.List(t.Context(), u.TenantID, device)
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	rules := findings.Accepted{Device: "fw", Check: "any-any", Severity: "medium", Objects: map[string]string{"rule 3": fp("x"), "rule 7": fp("y")}, Reason: "Only the lab", Until: &today}

	if err := f.Accept(t.Context(), bob, rules); !errors.Is(err, findings.ErrNotAdmin) {
		t.Errorf("a viewer: %v", err)
	}
	yesterday, long := today.AddDate(0, 0, -1), strings.Repeat("ä", findings.MaxReason+1)
	many := map[string]string{}
	for i := range findings.MaxObjects + 1 {
		many[strconv.Itoa(i)] = fp("x")
	}
	for name, change := range map[string]func(a *findings.Accepted){
		"no reason": func(a *findings.Accepted) { a.Reason = "" }, "a long reason": func(a *findings.Accepted) { a.Reason = long },
		"no device": func(a *findings.Accepted) { a.Device = "" }, "no check": func(a *findings.Accepted) { a.Check = "" }, "no severity": func(a *findings.Accepted) { a.Severity = "" },
		"a zero in a name":    func(a *findings.Accepted) { a.Objects = map[string]string{"rule\x003": fp("x")} },
		"nothing it is about": func(a *findings.Accepted) { a.Objects = nil }, "no fingerprint": func(a *findings.Accepted) { a.Objects = map[string]string{"rule 3": ""} },
		"yesterday": func(a *findings.Accepted) { a.Until = &yesterday }, "too many objects": func(a *findings.Accepted) { a.Objects = many },
		"a note": func(a *findings.Accepted) {
			a.Objects = map[string]string{"rule 3": fp("x"), "rule 7": "[removed by relay: secret]"}
		},
		"too short": func(a *findings.Accepted) { a.Objects = map[string]string{"rule 3": fp("x")[1:]} }, "too long": func(a *findings.Accepted) { a.Objects = map[string]string{"rule 3": fp("x") + "0"} },
		"a long name": func(a *findings.Accepted) {
			a.Objects = map[string]string{strings.Repeat("r", findings.MaxText+1): fp("x")}
		}, "no name": func(a *findings.Accepted) { a.Objects = map[string]string{"": fp("x")} },
	} {
		a := rules
		change(&a)
		if err := f.Accept(t.Context(), alice, a); !errors.Is(err, findings.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(list(alice, "fw")) != 0 {
		t.Fatal("something was stored")
	}

	if err := f.Accept(t.Context(), alice, rules); err != nil {
		t.Fatal(err)
	}
	got := list(alice, "fw")
	if len(got) != 1 || got[0].Reason != "Only the lab" || got[0].By != "alice" || !got[0].Until.Equal(today) || !slices.Equal(got[0].About, []string{"rule 3", "rule 7"}) || got[0].More != 0 || findings.Over(got[0].Until, time.Now()) || !findings.Over(got[0].Until, today.AddDate(0, 0, 1)) {
		t.Fatalf("%+v", got)
	}
	if len(list(other, "fw")) != 0 || len(list(alice, "fw2")) != 0 {
		t.Error("another organization or device has it too")
	}
	about := func(u store.User, device, check, object string) []findings.Accepted {
		t.Helper()
		all, err := f.About(t.Context(), u.TenantID, device, []string{"x", check}, []string{"rule 5", object}, []string{fp("5"), object})
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	if all := about(alice, "fw", "any-any", "rule 7"); len(all) != 1 || all[0].Severity != "medium" || all[0].Objects["rule 7"] != fp("y") || len(all[0].Objects) != 2 {
		t.Errorf("for a review: %+v", all)
	}
	if all := about(alice, "fw", "any-any", fp("y")); len(all) != 1 || len(all[0].Objects) != 2 {
		t.Errorf("a review with another name for the same rule: %+v", all)
	}
	if len(about(other, "fw", "any-any", fp("y")))+len(about(alice, "fw", "any-any", fp("q")))+len(about(other, "fw", "any-any", "rule 7"))+len(about(alice, "fw2", "any-any", "rule 7"))+len(about(alice, "fw", "no-log", "rule 7"))+len(about(alice, "fw", "any-any", "rule 70")) != 0 {
		t.Error("a review gets what it doesn't need")
	}
	if err := f.TakeBack(t.Context(), other, got[0].ID); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("another organization takes it back: %v", err)
	}
	if err := f.TakeBack(t.Context(), bob, got[0].ID); !errors.Is(err, findings.ErrNotAdmin) {
		t.Errorf("a viewer takes it back: %v", err)
	}

	// The same rules again take its place, also when one is new. Another check or another rule doesn't.
	more := rules
	more.Until, more.Objects = nil, map[string]string{"rule 3": fp("z"), "rule 7": fp("y"), "rule 9": fp("w")}
	check, rule := rules, rules
	check.Check, rule.Objects = "no-log", map[string]string{"rule 1": fp("x")}
	for _, a := range []findings.Accepted{more, check, rule} {
		if err := f.Accept(t.Context(), alice, a); err != nil {
			t.Fatal(err)
		}
	}
	if got = list(alice, "fw"); len(got) != 3 || got[2].Until != nil || len(got[2].About) != 3 {
		t.Fatalf("%+v", got)
	}
	for _, c := range []struct {
		who   store.User
		known []string
		most  int
		want  int
	}{{alice, nil, 5, 3}, {alice, []string{"other"}, 5, 3}, {alice, []string{"other", "fw"}, 5, 0}, {alice, nil, 0, 0}, {other, nil, 5, 0}} {
		kept, err := f.Without(t.Context(), c.who.TenantID, c.known, c.most)
		if err != nil || (c.want == 0) != (len(kept) == 0) || c.want > 0 && !slices.Equal(kept, []findings.Kept{{Device: "fw", Number: c.want}}) {
			t.Errorf("devices with accepted findings, without %q: %+v %v", c.known, kept, err)
		}
	}
	for _, id := range []string{"", "x", "00000000-0000-0000-0000-000000000000"} {
		if err := f.TakeBack(t.Context(), alice, id); !errors.Is(err, findings.ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if err := f.TakeBack(t.Context(), alice, got[2].ID); err != nil || len(list(alice, "fw")) != 2 {
		t.Errorf("taking back: %v", err)
	}
	records, _, err := trail.List(t.Context(), alice.TenantID, audit.Filter{})
	if err != nil || len(records) != 5 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	if r := records[0]; r.Change != audit.FindingOpen || r.User != "alice" || r.Target != "any-any on fw: rule 3, rule 7, rule 9" {
		t.Errorf("%+v", r)
	}
	if r := records[4]; r.Change != audit.FindingAccepted || r.Target != "any-any on fw: rule 3, rule 7" || r.To != "accepted until "+today.Format("2 January 2006")+". Reason: Only the lab" {
		t.Errorf("%+v", r)
	}

	// All of a device in one step, only by an admin and only of the own organization.
	for i, on := range []string{"old", "old", "old 2"} {
		a := rules
		a.Device, a.Check = on, "check "+strconv.Itoa(i)
		if err := f.Accept(t.Context(), alice, a); err != nil {
			t.Fatal(err)
		}
	}
	for want, who := range map[error]store.User{findings.ErrNotFound: other, findings.ErrNotAdmin: bob} {
		if err := f.TakeBackAll(t.Context(), who, "old"); !errors.Is(err, want) || len(list(alice, "old")) != 2 {
			t.Errorf("%s takes all back: %v", who.DisplayName, err)
		}
	}
	if err := f.TakeBackAll(t.Context(), alice, "old"); err != nil || len(list(alice, "old")) != 0 || len(list(alice, "old 2")) != 1 || len(list(alice, "fw")) != 2 {
		t.Errorf("taking all back: %v", err)
	}
	if err := f.TakeBackAll(t.Context(), alice, "old"); !errors.Is(err, findings.ErrNotFound) {
		t.Errorf("once more: %v", err)
	}
	if records, _, err = trail.List(t.Context(), alice.TenantID, audit.Filter{}); err != nil || len(records) != 9 || records[0].Change != audit.FindingOpen || records[0].Target != "all accepted findings of old: 2" || records[0].TargetID != "" {
		t.Errorf("%d records, %+v, %v", len(records), records[0], err)
	}
	if err := f.TakeBackAll(t.Context(), alice, "old 2"); err != nil {
		t.Error(err)
	}

	// The same on another device leaves this one alone.
	elsewhere := rules
	elsewhere.Device, elsewhere.Objects = "fw2", map[string]string{"rule 1": fp("x"), "rule 3": fp("x"), "rule 7": fp("y")}
	if err := f.Accept(t.Context(), alice, elsewhere); err != nil || len(list(alice, "fw")) != 2 || len(list(alice, "fw2")) != 1 {
		t.Errorf("another device: %v", err)
	}

	// One that shares only a rule with another leaves that one alone.
	first, second := rules, rules
	first.Device, first.Objects = "shared", map[string]string{"rule 1": fp("x"), "rule 2": fp("y")}
	second.Device, second.Objects = "shared", map[string]string{"rule 2": fp("y"), "rule 3": fp("z")}
	if err := errors.Join(f.Accept(t.Context(), alice, first), f.Accept(t.Context(), alice, second)); err != nil || len(list(alice, "shared")) != 2 {
		t.Errorf("a shared rule: %v %+v", err, list(alice, "shared"))
	}
	// The same finding takes its place also when the relay shows a rule with another name.
	first.Objects = map[string]string{"rule one": fp("x"), "rule 2": fp("y")}
	if err := f.Accept(t.Context(), alice, first); err != nil || len(list(alice, "shared")) != 2 || !slices.Equal(list(alice, "shared")[0].About, []string{"rule 2", "rule one"}) {
		t.Errorf("another name: %v %+v", err, list(alice, "shared"))
	}

	// A record holds all of the longest reason, and as many names as there is room for.
	long = strings.Repeat("ä", findings.MaxReason-1) + "!"
	big := findings.Accepted{Device: "big", Check: "any-any", Severity: "low", Objects: map[string]string{}, Reason: long, Until: &today}
	for i := range findings.MaxObjects {
		big.Objects[fmt.Sprintf("rule %d", i+1)] = fp("x")
	}
	if err := f.Accept(t.Context(), alice, big); err != nil {
		t.Fatal(err)
	}
	if got := list(alice, "big"); len(got) != 1 || len(got[0].About) != 10 || got[0].About[9] != "rule 10" || got[0].More != findings.MaxObjects-10 {
		t.Errorf("many rules in the list: %+v", got)
	}
	records, _, err = trail.List(t.Context(), alice.TenantID, audit.Filter{})
	if r := records[0]; err != nil || !strings.HasSuffix(r.To, "ä!") || !strings.HasPrefix(r.Target, "any-any on big: rule 1, rule 2, ") || !regexp.MustCompile(`, rule (\d+) and \d+ more$`).MatchString(r.Target) || utf8.RuneCountInString(r.Target) > 300 {
		t.Errorf("%v %+v", err, r)
	}
	wordy := rules
	wordy.Device, wordy.Check, wordy.Objects = strings.Repeat("d", findings.MaxText), strings.Repeat("c", findings.MaxText), map[string]string{"rule 1": fp("x")}
	if err := f.Accept(t.Context(), alice, wordy); err != nil {
		t.Errorf("long names: %v", err)
	}

	// An admin who was made a viewer a moment ago no longer can.
	all := people.New(st, trail)
	if err := errors.Join(all.SetRole(t.Context(), alice, bob.ID, store.Admin), all.SetRole(t.Context(), alice, alice.ID, store.Viewer)); err != nil {
		t.Fatal(err)
	}
	if err := f.Accept(t.Context(), alice, rules); !errors.Is(err, findings.ErrNotAdmin) {
		t.Errorf("no longer an admin: %v", err)
	}

	// All organizations share the memory of the server, so there is a limit for a device and for an organization.
	fill := func(device string, rows, objects int) {
		t.Helper()
		if err := st.InTenant(t.Context(), bob.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
				SELECT $1, $2, 'c' || i, 'low', (SELECT jsonb_object_agg('rule ' || o, 'x') FROM generate_series(1, $4::int) o), 'r', 'bob' FROM generate_series(1, $3::int) i`, bob.TenantID, device, rows, objects)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	empty := func() {
		t.Helper()
		if err := st.InTenant(t.Context(), bob.TenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `DELETE FROM accepted_findings`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	full := rule
	full.Device = "full"
	for name, x := range map[string]struct {
		device                 string
		devices, rows, objects int
		full                   bool
	}{
		"room for one more on the device":            {"full", 1, findings.MaxStored - 1, 1, false},
		"many on the device":                         {"full", 1, findings.MaxStored, 1, true},
		"room for one more rule":                     {"full", 1, 1, findings.MaxStoredAbout - 1, false},
		"many rules on the device":                   {"full", 1, 1, findings.MaxStoredAbout, true},
		"many in the organization":                   {"other", findings.MaxTogether / 1000, 1000, 1, true},
		"many rules in the organization":             {"other", findings.MaxTogetherWith / 10_000, 1, 10_000, true},
		"room for one more rule in the organization": {"other", 1, 1, findings.MaxTogetherWith - 1, false},
	} {
		empty()
		for i := range x.devices {
			fill(strings.TrimSuffix(fmt.Sprint(x.device, i), "0"), x.rows, x.objects)
		}
		if err := f.Accept(t.Context(), bob, full); errors.Is(err, findings.ErrFull) != x.full || !x.full && err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	empty()
	fill("full", findings.MaxStored, 1)
	if full.Check = "c5"; f.Accept(t.Context(), bob, full) != nil {
		t.Error("one that takes the place of another needs no room")
	}
}

// A review compares every finding with every accepted one. That must not keep the server busy.
func TestCoversManyObjects(t *testing.T) {
	objects := make(map[string]string, findings.MaxObjects)
	for i := range findings.MaxObjects {
		objects[fmt.Sprint(i)] = fmt.Sprintf("%032x", i)
	}
	a, start := findings.Accepted{Check: "c", Severity: "low", Objects: objects}, time.Now()
	for range 100 {
		if !a.Covers("c", "low", objects) {
			t.Fatal("it is the same finding")
		}
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("100 findings took %s", took)
	}
}

func TestCovers(t *testing.T) {
	a := findings.Accepted{Check: "c", Severity: "medium", Objects: map[string]string{"1": "x", "2": "y"}}
	for name, x := range map[string]struct {
		check         string
		objects       map[string]string
		covers, about bool
	}{
		"the same":          {"c", map[string]string{"1": "x", "2": "y"}, true, true},
		"one went away":     {"c", map[string]string{"2": "y"}, true, true},
		"one was added":     {"c", map[string]string{"1": "x", "2": "y", "3": "z"}, false, true},
		"one has changed":   {"c", map[string]string{"1": "x", "2": "z"}, false, true},
		"another one":       {"c", map[string]string{"3": "z"}, false, false},
		"another name":      {"c", map[string]string{"3": "x", "2": "y"}, true, true},
		"only the print":    {"c", map[string]string{"3": "x"}, true, true},
		"print and a new":   {"c", map[string]string{"3": "x", "4": "z"}, false, true},
		"only a name left":  {"c", map[string]string{"1": "z"}, false, true},
		"another check":     {"d", map[string]string{"1": "x"}, false, false},
		"about nothing":     {"c", nil, false, false},
		"empty fingerprint": {"c", map[string]string{"3": ""}, false, false},
	} {
		if c, b := a.Covers(x.check, "medium", x.objects), a.About(x.check, x.objects); c != x.covers || b != x.about {
			t.Errorf("%s: %s", name, fmt.Sprint(c, b))
		}
	}
	for _, x := range []struct {
		before, now string
		worse       bool
	}{{"medium", "medium", false}, {"medium", "high", true}, {"medium", "low", false}, {"low", "medium", true}, {"info", "low", true}, {"high", "info", false}, {"medium", "critical", true}, {"new", "new", false}, {"new", "low", true}} {
		a.Severity = x.before
		if c, w := a.Covers("c", x.now, a.Objects), a.Worse("c", x.now, a.Objects); c == x.worse || w != x.worse {
			t.Errorf("from %s to %s: %v %v", x.before, x.now, c, w)
		}
		if a.Worse("d", x.now, a.Objects) || a.Worse("c", x.now, map[string]string{"1": "other"}) {
			t.Errorf("from %s to %s: another finding", x.before, x.now)
		}
	}
}
