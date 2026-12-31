// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// authenticated is the number of Authenticated Users, S-1-5-11, as the directory sends it.
const authenticated = "\x01\x01\x00\x00\x00\x00\x00\x05\x0b\x00\x00\x00"

const domainAdmins = "CN=Domain Admins,CN=Users," + directory.Base

// reviewForServer is a review as a Besfort server gets it, with the objects of each finding.
func reviewForServer(t *testing.T, l *lab) activedirectory.ReviewPage {
	t.Helper()
	r, err := callIn[activedirectory.ReviewPage](sdk.WithFingerprint(t.Context(), []byte("secret of the relay")), l, l.conn, "review_directory", `{"limit":200}`)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// prints are the fingerprints of one check, and how many of its findings have none.
func prints(r activedirectory.ReviewPage, check string) (all map[string]bool, none int) {
	all = map[string]bool{}
	for _, f := range r.Findings {
		if f.ID != check {
			continue
		}
		if len(f.Objects) == 0 {
			none++
		}
		for _, print := range f.Objects {
			all[print] = true
		}
	}
	return all, none
}

// What somebody accepted stays accepted as long as the check would say the same about the same account.
func TestWhatOpensAnAcceptedFindingAgain(t *testing.T) {
	t.Parallel()
	type set struct {
		dn, attribute string
		values        []string
	}
	ordinary, admin := directory.UserDN(1), directory.UserDN(2)
	flags := func(dn, value string) set { return set{dn, "userAccountControl", []string{value}} }
	ring := func(names ...string) (all []set) { // groups that contain each other
		for _, name := range names {
			dn := directory.GroupDN(name)
			all = append(all, set{dn, "objectCategory", []string{"group"}}, set{dn, "sAMAccountName", []string{name}}, set{dn, "objectSid", []string{directory.SID(9000 + uint32(name[0]))}})
		}
		for i, name := range names { // when all of them are there
			all = append(all, set{directory.GroupDN(name), "member", []string{directory.GroupDN(names[(i+1)%len(names)])}})
		}
		return append(all, set{directory.GroupDN("Project South"), "member", nil}, set{directory.GroupDN("Project North"), "member", nil})
	}
	team := func(people ...int) set { // Domain Admins has some members of its own, too
		s := set{directory.GroupDN("Server Team"), "member", nil}
		for _, i := range people {
			s.values = append(s.values, directory.UserDN(i))
		}
		return s
	}
	class, number := set{identity("S-1-5-11"), "objectClass", []string{"foreignSecurityPrincipal"}}, set{identity("S-1-5-11"), "objectSid", []string{authenticated}}
	domainUsers := directory.GroupDN("Alle")
	all := []set{{domainUsers, "objectCategory", []string{"group"}}, {domainUsers, "objectClass", []string{"group"}}, {domainUsers, "sAMAccountType", []string{"268435456"}}, {domainUsers, "sAMAccountName", []string{"Alle"}}, {domainUsers, "objectSid", []string{directory.SID(513)}}, {backup, "member", []string{domainUsers}}}
	for _, c := range []struct {
		what, check   string
		before, after []set
		open          bool
	}{
		{"nothing changed", "AD-001", []set{flags(ordinary, "66048")}, nil, false},
		{"another name", "AD-001", []set{flags(ordinary, "66048")}, []set{{ordinary, "sAMAccountName", []string{"renamed"}}}, false},
		{"a new account with the old name", "AD-001", []set{flags(ordinary, "66048")}, []set{{ordinary, "objectSid", []string{directory.SID(7777)}}}, true},
		{"another password", "AD-001", []set{flags(ordinary, "66048")}, []set{{ordinary, "pwdLastSet", []string{daysAgo(3)}}}, false},
		{"an administrator now, as serious as before", "AD-003", []set{flags(ordinary, "640")}, []set{{backup, "member", []string{directory.UserDN(8), ordinary}}}, true},
		{"in Domain Admins now, before in a small group", "AD-001", []set{flags(ordinary, "66048"), {backup, "member", []string{directory.UserDN(8), ordinary}}}, []set{team(1)}, true},
		{"the same with a check that is as serious for both", "AD-003", []set{flags(ordinary, "640"), {backup, "member", []string{directory.UserDN(8), ordinary}}}, []set{team(1)}, true},
		{"longer ago", "AD-006", []set{{ordinary, "lastLogonTimestamp", []string{daysAgo(120)}}}, []set{{ordinary, "lastLogonTimestamp", []string{daysAgo(150)}}}, false},
		{"another password in the description", "AD-008", []set{{ordinary, "description", []string{"Kennwort: Sommer2026!"}}}, []set{{ordinary, "description", []string{"Kennwort: Winter2026!"}}}, true},
		{"in one more admin group", "AD-010", nil, []set{{backup, "member", []string{directory.UserDN(8), directory.UserDN(14)}}}, true},
		{"an old password, in one more admin group", "AD-011", []set{{admin, "pwdLastSet", []string{daysAgo(400)}}}, []set{{backup, "member", []string{directory.UserDN(8), admin}}}, true},
		{"an older password", "AD-011", []set{{admin, "pwdLastSet", []string{daysAgo(400)}}}, []set{{admin, "pwdLastSet", []string{daysAgo(500)}}}, false},
		{"a service name, in one more admin group", "AD-012", []set{{admin, "servicePrincipalName", []string{"HTTP/web"}}}, []set{{backup, "member", []string{directory.UserDN(8), admin}}}, true},
		{"another service name", "AD-012", []set{{admin, "servicePrincipalName", []string{"HTTP/web"}}}, []set{{admin, "servicePrincipalName", []string{"HTTP/other"}}}, false},
		{"krbtgt, older", "AD-013", []set{{krbtgt, "pwdLastSet", []string{daysAgo(200)}}}, []set{{krbtgt, "pwdLastSet", []string{daysAgo(300)}}}, false},
		{"another old Windows", "AD-014", []set{{computer(4), "operatingSystem", []string{"Windows 7 Professional"}}}, []set{{computer(4), "operatingSystem", []string{"Windows 8.1 Pro"}}}, true},
		{"another release of Windows 11", "AD-014", []set{{computer(4), "operatingSystemVersion", []string{"10.0 (22621)"}}}, []set{{computer(4), "operatingSystemVersion", []string{"10.0 (22631)"}}}, true},
		{"a computer in an admin group", "AD-016", []set{flags(computer(4), "528384")}, []set{{backup, "member", []string{directory.UserDN(8), computer(4)}}}, true},
		{"an unused computer, longer ago", "AD-015", []set{{computer(4), "lastLogonTimestamp", []string{daysAgo(120)}}}, []set{{computer(4), "lastLogonTimestamp", []string{daysAgo(150)}}}, false},
		{"more computers", "AD-017", []set{{directory.Base, "ms-DS-MachineAccountQuota", []string{"1"}}}, []set{{directory.Base, "ms-DS-MachineAccountQuota", []string{"10"}}}, true},
		{"shorter passwords", "AD-018", []set{{directory.Base, "minPwdLength", []string{"7"}}}, []set{{directory.Base, "minPwdLength", []string{"6"}}}, true},
		{"no lockout beside short passwords", "AD-018", []set{{directory.Base, "minPwdLength", []string{"7"}}}, []set{{directory.Base, "lockoutThreshold", []string{"0"}}}, true},
		{"a circle with one group less", "AD-020", ring("A", "B", "C"), ring("A", "B"), false},
		{"a circle with one more", "AD-020", ring("A", "B", "C"), ring("A", "B", "C", "D"), true},
		{"everybody in one more admin group", "AD-021", []set{class, number, {backup, "member", []string{identity("S-1-5-11")}}}, []set{{directory.GroupDN("Server Team"), "member", []string{identity("S-1-5-11")}}}, true},
		{"the group of everybody in one more admin group", "AD-021", all, []set{{directory.GroupDN("Server Team"), "member", []string{domainUsers}}}, true},
		{"many administrators, one less", "AD-009", []set{team(20, 21, 22, 23, 24, 25)}, []set{team(20, 21, 22, 23, 24)}, false},
		{"many administrators, one more", "AD-009", []set{team(20, 21, 22, 23, 24, 25)}, []set{team(20, 21, 22, 23, 24, 25, 26)}, true},
		{"many administrators, another one", "AD-009", []set{team(20, 21, 22, 23, 24, 25)}, []set{team(20, 21, 22, 23, 24, 26)}, true},
	} {
		l := newReview(t, 40)
		for _, s := range c.before {
			l.dir.Set(s.dn, s.attribute, s.values...)
		}
		accepted, none := prints(reviewForServer(t, l), c.check)
		if len(accepted) == 0 || none > 0 {
			t.Errorf("%s: nothing to accept", c.what)
			continue
		}
		for _, s := range c.after {
			l.dir.Set(s.dn, s.attribute, s.values...)
		}
		now, none := prints(reviewForServer(t, l), c.check)
		open := false
		for print := range now {
			open = open || !accepted[print]
		}
		if open != c.open || len(now) == 0 || none > 0 {
			t.Errorf("%s: open again %v, want %v (%d fingerprints, %d findings without)", c.what, open, c.open, len(now), none)
		}
	}
}

// Without the number of an account, or when nobody knows who is an administrator, a change could stay unseen.
func TestWhatNobodyCanAccept(t *testing.T) {
	t.Parallel()
	admin := directory.UserDN(2)
	hide := func(l *lab) { l.dir.Set("CN=Account Operators,CN=Builtin,"+directory.Base, "objectSid") }
	nobody := func(l *lab) { // the relay may not read who is in the main groups
		l.dir.Set(domainAdmins, "member")
		l.dir.Set("CN=Administrators,CN=Builtin,"+directory.Base, "member")
		l.dir.Set(directory.UserDN(14), "primaryGroupID", "513")
	}
	set := func(dn, attribute string, values ...string) func(*lab) {
		return func(l *lab) { l.dir.Set(dn, attribute, values...) }
	}
	never, old := set(directory.UserDN(1), "userAccountControl", "66048"), set(admin, "pwdLastSet", daysAgo(400))
	for _, c := range []struct {
		what, check string
		changes     []func(*lab)
		want        bool // to accept
	}{
		{"everything there", "AD-001", []func(*lab){never}, true},
		{"no number", "AD-001", []func(*lab){never, set(directory.UserDN(1), "objectSid")}, false},
		{"nobody knows the administrators", "AD-001", []func(*lab){never, set(domainAdmins, "objectSid")}, false},
		{"a hidden admin group", "AD-001", []func(*lab){never, hide}, false},
		{"hidden members", "AD-001", []func(*lab){never, nobody}, false},
		{"a disabled administrator", "AD-010", nil, true},
		{"a disabled administrator, a hidden group", "AD-010", []func(*lab){hide}, false},
		{"an old password", "AD-011", []func(*lab){old}, true},
		{"an old password, a hidden group", "AD-011", []func(*lab){old, hide}, false},
		{"a service name", "AD-012", []func(*lab){set(admin, "servicePrincipalName", "HTTP/web")}, true},
		{"a service name, a hidden group", "AD-012", []func(*lab){set(admin, "servicePrincipalName", "HTTP/web"), hide}, false},
		{"a computer", "AD-016", []func(*lab){set(computer(4), "userAccountControl", "528384")}, true},
		{"a computer, a hidden group", "AD-016", []func(*lab){set(computer(4), "userAccountControl", "528384"), hide}, false},
		{"everybody", "AD-021", []func(*lab){set(identity("S-1-5-11"), "objectClass", "foreignSecurityPrincipal"), set(identity("S-1-5-11"), "objectSid", authenticated), set(backup, "member", identity("S-1-5-11"))}, true},
		{"everybody, a hidden group", "AD-021", []func(*lab){set(identity("S-1-5-11"), "objectClass", "foreignSecurityPrincipal"), set(identity("S-1-5-11"), "objectSid", authenticated), set(backup, "member", identity("S-1-5-11")), hide}, false},
		{"many administrators", "AD-009", []func(*lab){set(directory.GroupDN("Server Team"), "member", many()...)}, true},
		{"many administrators, one of them hidden", "AD-009", []func(*lab){set(directory.GroupDN("Server Team"), "member", many()...), set(directory.UserDN(25), "userAccountControl")}, false},
	} {
		l := newReview(t, 40)
		for _, change := range c.changes {
			change(l)
		}
		r := reviewForServer(t, l)
		if all, none := prints(r, c.check); len(all) > 0 != c.want || none > 0 == c.want {
			t.Errorf("%s: %d fingerprints, %d findings without, want some %v: %+v", c.what, len(all), none, c.want, r.NotChecked)
		}
	}
}

func many() (all []string) {
	for i := 20; i < 27; i++ {
		all = append(all, directory.UserDN(i))
	}
	return all
}

// Somebody who accepted that the updates end soon did not accept a computer without them.
func TestTheEndOfUpdatesOpensAFindingAgain(t *testing.T) {
	t.Parallel()
	l := newReview(t, 40)
	l.dir.Set(computer(4), "operatingSystem", "Windows Server 2016 Standard")
	soon, _ := prints(reviewForServer(t, l), "AD-014")
	activedirectory.SetNowForTest(l.conn, directory.Now.AddDate(0, 0, 1))
	later, _ := prints(reviewForServer(t, l), "AD-014")
	activedirectory.SetNowForTest(l.conn, directory.Now.AddDate(0, 0, 40))
	ended, _ := prints(reviewForServer(t, l), "AD-014")
	if len(soon) != 1 || !maps.Equal(soon, later) || len(ended) == 0 || maps.Equal(soon, ended) {
		t.Errorf("%v, one day later %v, ended %v", soon, later, ended)
	}
}

// A server takes an accepted finding for replaced when a later one of the same check has all of its names.
func TestTwoFindingsOfOneCheckHaveTheirOwnNames(t *testing.T) {
	t.Parallel()
	l := newReview(t, 40)
	l.dir.Set(directory.Base, "minPwdLength", "7")
	l.dir.Set(directory.Base, "lockoutThreshold", "0")
	seen := map[string]bool{}
	for _, f := range reviewForServer(t, l).Findings {
		if f.ID != "AD-018" {
			continue
		}
		for name := range f.Objects {
			if seen[name] {
				t.Errorf("two are about %s", name)
			}
			seen[name] = true
		}
	}
	// Not "password length": a Besfort server takes the word after "password" in its audit trail for a secret, and hides it.
	if len(seen) != 2 || !seen["domain birkholm, minimum length"] || !seen["domain birkholm, lockout"] {
		t.Errorf("%v", seen)
	}
}

// An AI client gets none of it, and neither does anybody when the answer gets too large.
func TestObjectsOnlyForAServer(t *testing.T) {
	t.Parallel()
	l := newReview(t, 40)
	for _, f := range review(t, l).Findings {
		if f.Objects != nil {
			t.Errorf("an AI client gets %v", f.Objects)
		}
	}
	for _, tool := range l.conn.Tools() {
		if tool.Name != "review_directory" {
			continue
		}
		page, err := tool.Call(sdk.WithFingerprint(t.Context(), []byte("s")), nil)
		if err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(page); strings.Count(string(raw), `"objects"`) != 2 {
			t.Errorf("%s", raw)
		}
		if raw, _ := json.Marshal(page.(sdk.Marked).WithoutObjects()); strings.Contains(string(raw), `"objects"`) || strings.Count(string(raw), `"detail"`) != 2 {
			t.Errorf("without them: %s", raw)
		}
		if raw, _ := json.Marshal(page); strings.Count(string(raw), `"objects"`) != 2 {
			t.Errorf("the page itself lost them: %s", raw)
		}
	}
}

// Two with the same name, too many of them, and a name that the last check would change.
func TestFindingsWithoutObjects(t *testing.T) {
	t.Parallel()
	print := func(v any) (string, error) { return fmt.Sprintf("%032x", len(fmt.Sprint(v))), nil }
	many := &checks.Finding{ID: "X-1"}
	for i := range 1001 {
		many.About(fmt.Sprint("user ", i), "id")
	}
	for what, f := range map[string]*checks.Finding{
		"nothing said":    {ID: "X-1"},
		"the same name":   (&checks.Finding{ID: "X-1"}).About("user a", "1").About("user a", "2"),
		"no id":           (&checks.Finding{ID: "X-1"}).About("user a", "1").About("user b", ""),
		"a very long one": (&checks.Finding{ID: "X-1"}).About(strings.Repeat("a", 201), "1"),
		"too many":        many,
	} {
		if got := checks.WithObjects(t.Context(), "dc", []checks.Finding{*f}, print); got[0].Objects != nil {
			t.Errorf("%s: %v", what, got[0].Objects)
		}
	}
	if got := checks.WithObjects(t.Context(), "dc", []checks.Finding{*(&checks.Finding{ID: "X-1"}).About("user a", "1")}, print); len(got[0].Objects) != 1 {
		t.Errorf("one: %v", got[0].Objects)
	}
}
