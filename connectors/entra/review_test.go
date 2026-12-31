// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/connectortest"
	mock "github.com/besfort-ai/besfort/mock/entra"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func (l *lab) review() *entra.Report {
	l.t.Helper()
	l.SameIDs()
	r, err := must(entra.New(l.cl)).Review(l.t.Context(), "")
	if err != nil {
		l.t.Fatal(err)
	}
	connectortest.Summary(l.t, r)
	return r
}

// short is each finding on a line, and gaps are the IDs of the checks with one.
func short(r *entra.Report) string {
	var all []string
	for _, f := range r.Findings {
		all = append(all, fmt.Sprintf("%s %s %s: %s", f.ID, f.Severity, f.Object, f.Detail))
	}
	return strings.Join(all, "\n")
}

func gaps(r *entra.Report) string {
	var all []string
	for _, g := range r.NotChecked {
		all = append(all, strings.TrimPrefix(g.ID, "ENT-00"))
	}
	slices.Sort(all)
	return strings.Join(all, "")
}

func reasons(r *entra.Report) string {
	var all []string
	for _, g := range r.NotChecked {
		all = append(all, g.ID+" "+g.Reason)
	}
	return strings.Join(all, "\n")
}

// empty is a directory with two global administrators and nothing to find.
func empty(t *testing.T, cfg entra.DeviceConfig) *lab {
	l := start(t, cfg)
	l.Users = []mock.Object{mock.User(1, "Anna Albers"), mock.User(2, "Ben Busch")}
	l.Groups, l.Members, l.Eligible = nil, map[string][]string{}, nil
	l.Assignments = []mock.Object{mock.Assignment(1, 1, 301), mock.Assignment(2, 2, 301)}
	return l
}

func TestReview(t *testing.T) {
	r := start(t, usual).review()
	const want = "ENT-001 medium account David Dorn (david_partner.example#EXT#@example.com): It has: Printer Helper, only a part of the directory: one object, such as an app or a group.\n" +
		"ENT-003 medium role Global Administrator: It is Anna Albers (anna.albers@example.com).\n" +
		"ENT-002 low account Björn Brandt (bjoern.brandt@example.com): It has: Global Administrator, may switch it on; Helpdesk Administrator, through the group Office Admins.\n" +
		"ENT-005 info group Office Admins: It has: Helpdesk Administrator. People in it, also through other groups: 3. They are Anna Albers (anna.albers@example.com), Björn Brandt (bjoern.brandt@example.com), Clara Celik (clara.celik@example.com)."
	if short(r) != want || gaps(r) != "" || r.Admins != 4 || r.Total != 4 || r.Counts["medium"] != 2 || r.CountsByID["ENT-002"] != 1 || len(r.Checks) != 4 {
		t.Errorf("%s\n%s\n%+v", short(r), reasons(r), r)
	}
	for _, note := range []string{"whether they hide their members: 1.", "switch on the membership for a time", "No finding does not mean that everything is fine."} {
		if !strings.Contains(strings.Join(r.Notes, "\n"), note) {
			t.Errorf("%q is missing in %q", note, r.Notes)
		}
	}
	page := r.Markdown()
	for _, part := range []string{"# Directory review: office\n\nMicrosoft Entra ID. Generated ", "People with an admin role: 4.", "ENT-003"} {
		if !strings.Contains(page, part) {
			t.Errorf("%q is missing in\n%s", part, page)
		}
	}
	if !connectortest.Summary(t, r) || !strings.Contains(r.Summary, "hide") {
		t.Errorf("a group may hide its members, and the summary doesn't begin with it: %q", r.Summary)
	}
	if r := empty(t, usual).review(); short(r) != "" || gaps(r) != "" || connectortest.Summary(t, r) || r.Admins != 2 || !strings.Contains(strings.Join(r.Notes, "\n"), "That is no proof") {
		t.Errorf("nothing to find: %s\n%s", short(r), reasons(r))
	}
}

func TestReviewOfGuests(t *testing.T) {
	l := empty(t, usual)
	l.Users = append(l.Users, mock.User(3, "Gina Gast", "userType", "Guest"))
	for name, x := range map[string]struct {
		severity string
		given    mock.Object
	}{
		"privileged, everywhere": {"high", mock.Assignment(3, 3, 302)},
		"privileged, for a part": {"medium", mock.Assignment(3, 3, 302, "directoryScopeId", "/administrativeUnits/"+mock.ID(401))},
		"not privileged":         {"medium", mock.Assignment(3, 3, 303)},
		"nobody says it":         {"medium", mock.Assignment(3, 3, 304)},
	} {
		l.Assignments = append(l.Assignments[:2:2], x.given)
		if got := short(l.review()); !strings.HasPrefix(got, "ENT-001 "+x.severity+" account Gina Gast") || strings.Contains(got, "\n") {
			t.Errorf("%s: %s", name, got)
		}
	}
	// One who is switched off is only in the other check, and one who may only switch the role on counts.
	l.Users[2]["accountEnabled"] = false
	if got := short(l.review()); !strings.HasPrefix(got, "ENT-002 low account Gina Gast") || strings.Contains(got, "\n") {
		t.Errorf("switched off: %s", got)
	}
	l.Users[2]["accountEnabled"] = true
	l.Assignments, l.Eligible = l.Assignments[:2], []mock.Object{mock.Assignment(3, 3, 302)}
	if got := short(l.review()); !strings.HasPrefix(got, "ENT-001 high account Gina Gast") || !strings.Contains(got, "Helpdesk Administrator, may switch it on.") {
		t.Errorf("eligible: %s", got)
	}
}

func TestReviewOfGlobalAdmins(t *testing.T) {
	with := func(n int) *lab {
		l := empty(t, usual)
		l.Users, l.Assignments = nil, nil
		for i := range n {
			l.Users = append(l.Users, mock.User(i+1, fmt.Sprintf("Person %d", i+1)))
			l.Assignments = append(l.Assignments, mock.Assignment(i+1, i+1, 301))
		}
		return l
	}
	for n, want := range map[int]string{0: "", 1: "ENT-003", 2: "", 4: "", 5: "ENT-004"} {
		r := with(n).review()
		if got := short(r); want == "" && got != "" || !strings.HasPrefix(got, want) || strings.Contains(got, "\n") {
			t.Errorf("%d: %s", n, got)
		}
		if got := gaps(r); n == 0 && got != "34" || n > 0 && got != "" {
			t.Errorf("%d: %s", n, reasons(r))
		}
		if n == 5 && r.Findings[0].Title != "5 people are global administrators, or may become one for a time" {
			t.Errorf("%+v", r.Findings[0])
		}
	}
	// Who is switched off, who has the role only for a part, and an app don't count. The same person counts once.
	l := with(2)
	l.Users[1]["accountEnabled"] = false
	l.Assignments = append(l.Assignments, mock.Assignment(3, 1, 301, "directoryScopeId", "/administrativeUnits/"+mock.ID(401)), mock.Assignment(4, 203, 301))
	l.Eligible = []mock.Object{mock.Assignment(5, 1, 301)}
	if got := short(l.review()); !strings.Contains(got, "ENT-003 medium role Global Administrator: It is Person 1 (person.1@example.com).") {
		t.Errorf("only one: %s", got)
	}
	l = with(1)
	l.Users = append(l.Users, mock.User(2, "Person 2"))
	l.Assignments = append(l.Assignments, mock.Assignment(3, 2, 301, "directoryScopeId", "/administrativeUnits/"+mock.ID(401)))
	if got := short(l.review()); !strings.HasPrefix(got, "ENT-003 ") {
		t.Errorf("the other one is no admin of the whole directory: %s", got)
	}
	// Of one it isn't known whether the account is switched on. Without it there can be too few, or no more than four.
	for n, want := range map[int]string{2: " 23", 3: " 2", 5: "ENT-004 or fewer 2", 6: "ENT-004 2"} {
		l := with(n)
		l.Users[1]["accountEnabled"] = nil
		r, got := l.review(), ""
		for _, f := range r.Findings {
			if got += f.ID; strings.Contains(f.Detail, "so there can be fewer") {
				got += " or fewer"
			}
		}
		if got += " " + gaps(r); got != want {
			t.Errorf("%d, one of unknown state: %s\n%s", n, got, reasons(r))
		}
	}
	// The same role for two parts of the directory.
	l = empty(t, usual)
	l.Users = append(l.Users, mock.User(3, "Gina Gast", "userType", "Guest"))
	l.Assignments = append(l.Assignments, mock.Assignment(3, 3, 302, "directoryScopeId", "/administrativeUnits/"+mock.ID(401)), mock.Assignment(4, 3, 302, "directoryScopeId", "/administrativeUnits/"+mock.ID(402)))
	if got := short(l.review()); !strings.Contains(got, "administrative unit (2 times).") || strings.Contains(got, "more") {
		t.Errorf("two parts: %s", got)
	}
}

// unclear says whether nobody can accept the finding.
func unclear(f checks.Finding) bool {
	return checks.WithObjects(context.Background(), "", []checks.Finding{f}, func(any) (string, error) { return "made-up", nil })[0].Objects == nil
}

// oneUnclear is the same for the finding about only one global administrator.
func oneUnclear(r *entra.Report) bool {
	return slices.ContainsFunc(r.Findings, func(f checks.Finding) bool { return f.ID == "ENT-003" && unclear(f) })
}

// An assignment that lacks its role, or for what it counts, can be one more global administrator.
func TestReviewOfUnknownAssignments(t *testing.T) {
	const scope, role = "directoryScopeId", "roleDefinitionId"
	with := func(sure, open int, field string) *lab {
		l := empty(t, usual)
		l.Users, l.Assignments = nil, nil
		for i := range sure + open {
			l.Users = append(l.Users, mock.User(i+1, fmt.Sprintf("Person %d", i+1)))
			one := mock.Assignment(i+1, i+1, 301)
			if i >= sure {
				one[field] = nil
			}
			l.Assignments = append(l.Assignments, one)
		}
		return l
	}
	for _, field := range []string{scope, role} {
		for _, x := range []struct {
			sure, open int
			want       string
		}{{1, 5, " 34"}, {1, 1, " 34"}, {2, 1, " 4"}, {4, 1, " 4"}, {5, 1, "ENT-004 unclear "}} {
			r, got := with(x.sure, x.open, field).review(), ""
			for _, f := range r.Findings {
				if got += f.ID; unclear(f) {
					got += " unclear"
				}
			}
			if got += " " + gaps(r); got != x.want {
				t.Errorf("%s, %d and %d: %q\n%s", field, x.sure, x.open, got, reasons(r))
			}
			if x.sure < 5 && !strings.Contains(reasons(r), fmt.Sprintf("found %d global administrators. For %d more", x.sure, x.open)) {
				t.Errorf("%s, %d and %d: %s", field, x.sure, x.open, reasons(r))
			}
		}
		// A group counts too. Somebody who has the role anyway, who is switched off, or an app doesn't.
		l := with(1, 1, field)
		l.Groups, l.Members = []mock.Object{mock.Group(103, "Office Admins")}, map[string][]string{}
		l.Assignments[1]["principalId"] = mock.ID(103)
		if r := l.review(); r.CountsByID["ENT-003"] != 0 || gaps(r) != "34" {
			t.Errorf("%s, a group: %s\n%s", field, short(r), reasons(r))
		}
		for name, id := range map[string]string{"the same person": mock.ID(1), "an app": mock.ID(203)} {
			l := with(1, 1, field)
			l.Assignments[1]["principalId"] = id
			if r := l.review(); r.CountsByID["ENT-003"] != 1 || gaps(r) != "" {
				t.Errorf("%s, %s: %s\n%s", field, name, short(r), reasons(r))
			}
		}
		l = with(1, 1, field)
		l.Users[1]["accountEnabled"] = false
		if r := l.review(); r.CountsByID["ENT-003"] != 1 || gaps(r) != "" {
			t.Errorf("%s, switched off: %s\n%s", field, short(r), reasons(r))
		}
	}
	l := empty(t, usual)
	l.Users = append(l.Users, mock.User(3, "Gina Gast", "userType", "Guest"))
	l.Assignments = append(l.Assignments, mock.Assignment(3, 3, 302, scope, nil))
	if got := short(l.review()); !strings.HasPrefix(got, "ENT-001 ") || !strings.Contains(got, "It has: Helpdesk Administrator, for what it counts is not known.") {
		t.Errorf("a guest: %s", got)
	}
	l.Assignments[2] = mock.Assignment(3, 3, 302, role, nil)
	if got := short(l.review()); !strings.Contains(got, "It has: a role that is not known.") {
		t.Errorf("a guest with an unknown role: %s", got)
	}
}

// Each group with a role is named with the people in it. One that the relay can't look into takes answers about people away.
func TestReviewOfGroups(t *testing.T) {
	l := empty(t, usual)
	l.Users = append(l.Users, mock.User(3, "Carl Cohn"))
	l.Groups = []mock.Object{mock.Group(103, "Office Admins"), mock.Group(104, "Night Shift")}
	l.Members = map[string][]string{mock.ID(103): {mock.ID(1), mock.ID(104)}, mock.ID(104): {mock.ID(3), mock.ID(1), mock.ID(103)}}
	l.Assignments = append(l.Assignments, mock.Assignment(3, 103, 302))
	if r := l.review(); short(r) != "ENT-005 info group Office Admins: It has: Helpdesk Administrator. People in it, also through other groups: 2. They are Anna Albers (anna.albers@example.com), Carl Cohn (carl.cohn@example.com)." || gaps(r) != "" {
		t.Errorf("%s\n%s", short(r), reasons(r))
	}
	l.Groups[1]["visibility"] = "HiddenMembership"
	if r := l.review(); !strings.HasSuffix(short(r), "and can't see everybody.") || strings.Contains(short(r), "\n") || gaps(r) != "125" || !strings.Contains(reasons(r), "Night Shift") {
		t.Errorf("hidden inside: %s\n%s", short(r), reasons(r))
	}
	// With the largest role, it is also open how many global administrators there are.
	l.Assignments = []mock.Object{mock.Assignment(1, 1, 301), mock.Assignment(3, 104, 301)}
	if r := l.review(); r.CountsByID["ENT-003"] != 0 || gaps(r) != "12345" {
		t.Errorf("hidden: %s\n%s", short(r), reasons(r))
	}
	l.Groups[1]["visibility"], l.Members = "Private", map[string][]string{}
	if r := l.review(); !strings.Contains(short(r), "The relay sees no people in it.") || r.CountsByID["ENT-003"] != 1 {
		t.Errorf("empty: %s\n%s", short(r), reasons(r))
	}
	// Nobody in it, and no word on whether it hides them.
	l.Groups[1]["visibility"] = nil
	if r := l.review(); r.CountsByID["ENT-003"] != 1 || !strings.Contains(short(r), "whether they hide their members: Night Shift. So there can be somebody else.") || !oneUnclear(r) {
		t.Errorf("empty, and it can hide somebody: %s\n%s", short(r), reasons(r))
	}
	l.Members = map[string][]string{mock.ID(104): {mock.ID(1)}}
	if r := l.review(); r.CountsByID["ENT-003"] != 1 || strings.Contains(short(r), "somebody else") || oneUnclear(r) {
		t.Errorf("not empty: %s\n%s", short(r), reasons(r))
	}
}

// What was refused or is missing is never a clean answer.
func TestReviewWithoutPermissions(t *testing.T) {
	without := func(l *lab, gone ...any) *lab {
		l.Roles = slices.DeleteFunc(slices.Clone(l.Roles.(mock.List)), func(one any) bool { return slices.Contains(gone, one) })
		return l
	}
	if _, err := must(entra.New(without(empty(t, usual), "RoleManagement.Read.Directory").cl)).Review(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("roles: %v", err)
	}
	r := without(empty(t, usual), "User.Read.All").review()
	if short(r) != "" || gaps(r) != "123" || !strings.Contains(reasons(r), "whether they are guests: 2.") || !strings.Contains(reasons(r), "whether the account is switched on: 2.") {
		t.Errorf("users: %s\n%s", short(r), reasons(r))
	}
	l := start(t, usual)
	l.Assignments = l.Assignments[:3]
	if r := without(l, "GroupMember.Read.All").review(); gaps(r) != "125" || !strings.Contains(reasons(r), "Office Admins") && !strings.Contains(reasons(r), mock.ID(103)) {
		t.Errorf("groups: %s\n%s", short(r), reasons(r))
	}
	l = empty(t, usual)
	l.NoLicense, l.Assignments = 403, l.Assignments[:1]
	r = l.review()
	if gaps(r) != "1245" || !strings.HasPrefix(short(r), "ENT-003 ") || !strings.Contains(short(r), "so there can be somebody else.") {
		t.Errorf("no license: %s\n%s", short(r), reasons(r))
	}
	l = empty(t, usual)
	l.Others = []mock.Object{{"@odata.type": "#microsoft.graph.madeUp", "id": mock.ID(205)}}
	l.Assignments = append(l.Assignments, mock.Assignment(3, 205, 302))
	if r := l.review(); !strings.Contains(gaps(r), "12345") {
		t.Errorf("an unknown kind: %s", reasons(r))
	}
}

// When the relay doesn't see with the roles whether somebody is a guest, it takes that from the list of the users.
func TestReviewAsksForTheUsers(t *testing.T) {
	l := empty(t, usual)
	l.Users = append(l.Users, mock.User(3, "Gina Gast", "userType", "Guest"), mock.User(4, "Olaf Off", "accountEnabled", false))
	l.Assignments = append(l.Assignments, mock.Assignment(3, 3, 303), mock.Assignment(4, 4, 303))
	refuse := 0
	l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
		if refuse != 0 && r.URL.Path == "/v1.0/users" {
			w.WriteHeader(refuse)
			return true
		}
		if !strings.HasSuffix(r.URL.Path, "/roleAssignments") {
			return false
		}
		var out mock.List
		for _, a := range l.Assignments {
			one := mock.Object{"principal": mock.Object{"@odata.type": "#microsoft.graph.user", "id": a["principalId"], "displayName": "Somebody"}}
			for k, v := range a {
				one[k] = v
			}
			out = append(out, one)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(mock.Object{"value": out}); err != nil {
			t.Error(err)
		}
		return true
	}
	r := l.review()
	if got := short(r); r.CountsByID["ENT-001"] != 1 || r.CountsByID["ENT-002"] != 1 || r.Total != 2 || gaps(r) != "" {
		t.Errorf("%s\n%s", got, reasons(r))
	}
	refuse = 403
	if r := l.review(); r.Total != 0 || gaps(r) != "123" {
		t.Errorf("refused: %s\n%s", short(r), reasons(r))
	}
	refuse = 500
	if _, err := must(entra.New(l.cl)).Review(t.Context(), ""); err == nil {
		t.Error("an error of Microsoft is no answer")
	}
}

// Where names are hidden, a finding has the ID of the account.
func TestReviewHides(t *testing.T) {
	cfg := usual
	cfg.Hide = true
	r := start(t, cfg).review()
	b := string(must(json.Marshal(r)))
	for _, name := range []string{"Anna", "Björn", "David", "Dorn", "example.com"} {
		if strings.Contains(b, name) {
			t.Errorf("%s is in %s", name, b)
		}
	}
	if r.Total != 4 || !strings.Contains(b, "account "+mock.ID(4)) || !strings.Contains(b, "It is "+mock.ID(1)) {
		t.Error(b)
	}
}

func TestReviewTool(t *testing.T) {
	l := start(t, usual)
	l.SameIDs()
	conn := must(entra.New(l.cl))
	at := slices.IndexFunc(conn.Tools(), func(tool *sdk.Tool) bool { return tool.Name == "review_entra" })
	call := func(args string) (r entra.Report, err error) {
		v, err := conn.Tools()[at].Call(sdk.WithFingerprint(t.Context(), []byte("secret of the relay")), json.RawMessage(args))
		if err != nil {
			return r, err
		}
		return r, json.Unmarshal(must(json.Marshal(v)), &r)
	}
	one := must(call(`{"check":"ent-002"}`))
	if one.Total != 1 || one.Findings[0].ID != "ENT-002" || one.Counts["medium"] != 2 || !strings.Contains(one.Notes[0], "Only the findings of ENT-002") {
		t.Errorf("%+v", one)
	}
	if part := must(call(`{"offset":1,"limit":1}`)); part.Total != 4 || len(part.Findings) != 1 || part.Findings[0].ID != "ENT-003" || !part.More {
		t.Errorf("%+v", part)
	}
	asked := l.asked.Load()
	for _, args := range []string{`{"check":"FGT-001"}`, `{"offset":-1}`, `{"limit":-1}`} {
		if _, err := call(args); err == nil {
			t.Errorf("%s is no error", args)
		}
	}
	if l.asked.Load() != asked {
		t.Error("Microsoft was asked for nothing")
	}
	// Another name is the same finding, another role is a new one.
	marks := func() map[string]string { return must(call(`{"check":"ENT-001"}`)).Findings[0].Objects }
	first := marks()
	if again := marks(); len(first) != 1 || fmt.Sprint(first) != fmt.Sprint(again) {
		t.Errorf("%v %v", first, again)
	}
	l.Assignments = append(l.Assignments, mock.Assignment(9, 4, 303))
	if other := marks(); len(other) != 1 || fmt.Sprint(first) == fmt.Sprint(other) {
		t.Errorf("one more role: %v", other)
	}
	// One more person in a group with a role is a new finding, too. When the relay can't see everybody, nobody can accept it.
	group := func() map[string]string { return must(call(`{"check":"ENT-005"}`)).Findings[0].Objects }
	before := group()
	l.Members[mock.ID(104)] = append(l.Members[mock.ID(104)], mock.ID(6))
	if after := group(); len(before) != 1 || len(after) != 1 || fmt.Sprint(before) == fmt.Sprint(after) {
		t.Errorf("one more in the group: %v %v", before, after)
	}
	l.Groups[2]["visibility"] = "HiddenMembership"
	if hidden := group(); len(hidden) != 0 {
		t.Errorf("not everybody is seen: %v", hidden)
	}
}
