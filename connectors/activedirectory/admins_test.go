// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/mock/directory"
)

type admins = activedirectory.Page[activedirectory.Privileged]

func TestPrivileged(t *testing.T) {
	t.Parallel()
	l := newLab(t, 30)
	got := map[string]string{}
	p := must(call[admins](l, l.conn, "list_privileged_accounts", `{}`))
	for _, a := range p.Items {
		var in []string
		for _, r := range a.Groups {
			in = append(in, strings.Join(append(slices.Clone(r.Through), r.Group), "<"))
		}
		got[a.Name] = strings.Join(in, ", ")
	}
	want := map[string]string{
		"user2":     "Domain Admins, Domain Admins<Administrators",
		"user14":    "Domain Admins, Domain Admins<Administrators", // disabled, and only by its primary group
		"user5":     "Server Team<Domain Admins, Domain Admins<Server Team<Administrators",
		"user11":    "Server Team<Domain Admins, Domain Admins<Server Team<Administrators",
		"user8":     "Backup Operators",
		"Eve Other": "Backup Operators", // from another domain
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("privileged accounts:\n%v, want\n%v", got, want)
	}
	if notes := strings.Join(p.Notes, " "); !strings.Contains(notes, "the relay looked at Domain Admins, Schema Admins, Enterprise Admins, Group Policy Creator Owners, Administrators, Account Operators, Server Operators, Print Operators, Backup Operators. ") || !strings.Contains(notes, "Not found in this domain: Key Admins,") || strings.Contains(notes, "can't see") {
		t.Errorf("the notes do not say which groups were not found: %v", p.Notes)
	}
	l.dir.Set("CN=Print Operators,CN=Builtin,"+directory.Base, "objectSid")
	l.dir.Set("CN=Schema Admins,CN=Users,"+directory.Base, "objectSid")
	p = must(call[admins](l, l.conn, "list_privileged_accounts", `{}`))
	if notes := strings.Join(p.Notes, " "); !strings.Contains(notes, "Not found in this domain: Schema Admins, Key Admins,") || !strings.Contains(notes, "The relay's account can't see Print Operators. Every domain has") {
		t.Errorf("the notes do not say which group is hidden: %v", p.Notes)
	}
	for _, name := range []string{"Domain Admins,CN=Users", "Administrators,CN=Builtin"} {
		l := newLab(t, 30)
		l.dir.Set("CN="+name+","+directory.Base, "objectSid", directory.SID(9999))
		if _, err := call[admins](l, l.conn, "list_privileged_accounts", `{}`); !errors.Is(err, activedirectory.ErrIncomplete) {
			t.Errorf("without %s the list is not complete: %v", name, err)
		}
	}
}

// Each admin group of Windows counts, by its number and whatever its name is.
func TestEveryAdminGroup(t *testing.T) {
	t.Parallel()
	numbers := map[uint32]string{512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners", 526: "Key Admins", 527: "Enterprise Key Admins",
		544: "Administrators", 548: "Account Operators", 549: "Server Operators", 550: "Print Operators", 551: "Backup Operators"}
	l := newLab(t, 30)
	for _, dn := range []string{"Domain Admins,CN=Users", "Schema Admins,CN=Users", "Enterprise Admins,CN=Users", "Administrators,CN=Builtin", "Account Operators,CN=Builtin", "Backup Operators,CN=Builtin",
		"Group Policy Creator Owners,CN=Users", "Server Operators,CN=Builtin", "Print Operators,CN=Builtin"} {
		l.dir.Set("CN="+dn+","+directory.Base, "objectSid", directory.SID(9999))
	}
	l.dir.Set(directory.UserDN(14), "primaryGroupID", "513")
	want, who := map[string]string{}, 0
	for number := range numbers {
		dn := fmt.Sprintf("CN=Gruppe %d,CN=Users,%s", number, directory.Base)
		l.dir.Set(dn, "objectClass", "group")
		l.dir.Set(dn, "objectCategory", "group")
		l.dir.Set(dn, "sAMAccountName", fmt.Sprintf("Gruppe %d", number))
		l.dir.Set(dn, "sAMAccountType", "268435456")
		l.dir.Set(dn, "objectSid", directory.SID(number))
		l.dir.Set(dn, "member", directory.UserDN(who))
		want[fmt.Sprintf("user%d", who)] = fmt.Sprintf("Gruppe %d", number)
		who++
	}
	p := must(call[admins](l, l.conn, "list_privileged_accounts", `{}`))
	got := map[string]string{}
	for _, a := range p.Items {
		for _, r := range a.Groups {
			got[a.Name] += r.Group
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("one person in each group:\n%v, want\n%v", got, want)
	}
	for _, name := range numbers {
		if !strings.Contains(p.Notes[0], name) {
			t.Errorf("%s is not among the groups the relay looked at: %q", name, p.Notes[0])
		}
	}
	if !strings.Contains(p.Notes[0], "such as DnsAdmins") || strings.Contains(strings.Join(p.Notes, " "), "Nobody was found") {
		t.Errorf("notes: %q", p.Notes)
	}
}

// Hidden members of the most important groups don't go by without a word.
func TestAdminsOutOfSight(t *testing.T) {
	t.Parallel()
	for _, q := range []struct {
		hide []string
		want string
	}{
		{[]string{"Domain Admins,CN=Users", "Administrators,CN=Builtin"}, "Nobody was found in Domain Admins and Administrators."},
		{[]string{"Administrators,CN=Builtin"}, "Nobody was found in Administrators."},
		{[]string{"Domain Admins,CN=Users", "Server Team,OU=Groups"}, "Nobody was found in Domain Admins and Administrators."}, // only a group is left in the second
	} {
		l := newLab(t, 30)
		l.dir.Set(directory.UserDN(14), "primaryGroupID", "513")
		for _, name := range q.hide {
			l.dir.Set("CN="+name+","+directory.Base, "member")
		}
		p := must(call[admins](l, l.conn, "list_privileged_accounts", `{}`))
		if notes := strings.Join(p.Notes, "\n"); !strings.Contains(notes, q.want) {
			t.Errorf("hidden: %v, notes %s", q.hide, notes)
		}
	}
}

// The answer says what the relay's account may not see about them, and what is not in the list.
// One of the six is from another domain.
func TestPrivilegedWithoutDates(t *testing.T) {
	t.Parallel()
	const people = 30
	l := newLab(t, people)
	for i := range people {
		l.dir.Set(directory.UserDN(i), "lastLogon")
		l.dir.Set(directory.UserDN(i), "lastLogonTimestamp")
	}
	p := must(call[admins](l, l.conn, "list_privileged_accounts", `{}`))
	for _, want := range []string{"Nobody knows here when 6 of these accounts last signed in", "the relay looked at Domain Admins, ", "or rights given to somebody directly."} {
		if !strings.Contains(strings.Join(p.Notes, "\n"), want) {
			t.Errorf("without %q: %q", want, p.Notes)
		}
	}
}
