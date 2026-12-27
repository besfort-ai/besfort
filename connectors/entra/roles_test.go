// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"slices"
	"strings"
	"testing"

	mock "github.com/besfort-ai/relay/mock/entra"
)

const (
	globalAdmin   = "62e90394-69f5-4237-9190-012177145e10" // privileged
	globalReader  = "f2ef992c-3afb-46b9-b7cf-a126ee74c451" // privileged, too
	reportsReader = "4a5d8f65-41da-4de4-8968-e035b65339cf"
)

// An answer can come without whether a role is privileged, without its name, or without the role. Then the relay takes it from
// its own list, and what is not there stays "not known". What the answer says always comes first. The filter knows these names.
func TestRolesOfMicrosoft(t *testing.T) {
	for _, c := range []struct {
		id               string
		says             any  // about privileged
		listed           bool // among the roles
		name             any
		role, privileged string
	}{
		{globalAdmin, nil, true, "Quoted", "Quoted", "yes"},
		{strings.ToUpper(globalAdmin), nil, true, "Quoted", "Quoted", "yes"},
		{globalAdmin, false, true, "Quoted", "Quoted", "no"},
		{globalAdmin, nil, true, nil, "Global Administrator", "yes"},
		{globalAdmin, false, true, "", "Global Administrator", "no"},
		{globalAdmin, nil, false, nil, "Global Administrator", "yes"},
		{reportsReader, nil, true, "Quoted", "Quoted", "not known"},
		{reportsReader, nil, false, nil, "Reports Reader", "not known"},
		{mock.ID(301), nil, true, "Quoted", "Quoted", "not known"},
		{mock.ID(301), nil, false, nil, "not known", "not known"},
	} {
		l := start(t, usual)
		l.Assignments, l.Eligible, l.Definitions = l.Assignments[:1], nil, nil
		l.Assignments[0]["roleDefinitionId"] = c.id
		if c.listed {
			l.Definitions = []mock.Object{{"id": c.id, "displayName": c.name, "isBuiltIn": true, "isPrivileged": c.says}}
		}
		a := l.admins(`{}`)
		if a.Total != 1 || a.Items[0].Role != c.role || a.Items[0].Privileged != c.privileged {
			t.Errorf("%+v: %s", c, a.text)
		}
		if c.role != "not known" {
			for filter, want := range map[string]int{strings.ToLower(c.role[2:]): 1, c.id: 1, "zebra": 0} {
				if a := l.admins(`{"role":"` + filter + `"}`); a.Total != want || strings.Contains(a.notes(), "the name of their role is not known") {
					t.Errorf("%+v, filter %q: %s", c, filter, a.text)
				}
			}
		}
	}
}

// The refusal names the built-in roles, and says how to take a permission away.
func TestNamesInTheRefusal(t *testing.T) {
	const revoke = `To take away a permission, choose "Revoke admin consent" there and then "Remove permission".`
	for _, c := range []struct {
		roles, wids mock.List
		want        string
		revoke      bool
	}{
		{mock.List{"User.Read.All"}, mock.List{globalReader}, "take away from the app the admin roles Global Reader (" + globalReader + "). It needs only", false},
		{mock.List{"User.Read.All"}, mock.List{strings.ToUpper(globalReader), admin, globalReader, reportsReader}, "the admin roles Global Reader (" + globalReader + "), Reports Reader (" + reportsReader + ") and the admin roles with the IDs " + admin + ". It needs only", false},
		{mock.List{"Mail.Send"}, mock.List{globalReader}, "the permissions Mail.Send and the admin roles Global Reader (" + globalReader + "). It needs only", true},
		{mock.List{"Mail.Send"}, nil, "the permissions Mail.Send. It needs only", true},
	} {
		l := start(t, usual)
		l.Roles, l.Wids = c.roles, c.wids
		if err := l.signIn(); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), revoke) != c.revoke {
			t.Errorf("%v %v: %v", c.roles, c.wids, err)
		}
	}
	many := mock.List{globalAdmin, globalReader, reportsReader, "fe930be7-5e62-47db-91af-98c3a49a38b1", "729827e3-9c14-49f7-bb1b-9608f156bbb8", "194ae4cb-b126-40b2-bd5b-6091b380977d", "5d6b6bb7-de71-4623-b4af-96380a352509"}
	l := start(t, usual)
	l.Wids = many
	if err := l.signIn(); err == nil || !strings.Contains(err.Error(), " (and 2 more). It needs only") || slices.ContainsFunc(many[5:], func(id any) bool { return strings.Contains(err.Error(), id.(string)) }) {
		t.Error(err)
	}
}

// A name can be missing because somebody gave the permission only a moment ago. The notes say so, in both lists.
func TestNamesMissingRightAfterConsent(t *testing.T) {
	l := start(t, usual)
	l.Roles = mock.List{"GroupMember.Read.All", "RoleManagement.Read.Directory"}
	const wait = "the permission User.Read.All"
	for tool, args := range map[string]string{membersTool: `{"group":"Partners"}`, "list_entra_admins": `{}`} {
		if notes := l.must(tool, args).notes(); !strings.Contains(notes, wait) || !strings.Contains(notes, "If somebody has just given the permission, wait a few minutes and ask again.") {
			t.Errorf("%s: %s", tool, notes)
		}
	}
}
