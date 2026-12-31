// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	mock "github.com/besfort-ai/besfort/mock/entra"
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

// The relay doesn't find somebody's role in the list of roles. It asks for it by its ID, once, and the filter finds it.
func TestRoleMissingInTheList(t *testing.T) {
	l := start(t, usual)
	l.Unlisted, l.Definitions = l.Definitions[1:2], append(l.Definitions[:1:1], l.Definitions[2:]...) // Helpdesk Administrator
	var asked []string
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/roleDefinitions/") {
			asked = append(asked, r.URL.RequestURI())
		}
		return false
	}
	want := start(t, usual).admins(`{"role":"helpdesk"}`)
	if a := l.admins(`{"role":"helpdesk"}`); a.Total == 0 || a.Total != want.Total || a.lines() != want.lines() {
		t.Errorf("%s\nwant %s", a.text, want.lines())
	}
	if len(asked) != 1 || !strings.HasSuffix(asked[0], "/roleDefinitions/"+mock.ID(302)) {
		t.Errorf("asked %v", asked)
	}
	// Nobody gives this one either. The people with it stay in the list.
	l.Unlisted = nil
	if a := l.admins(`{}`); a.Total != start(t, usual).admins(`{}`).Total || !strings.Contains(a.text, `"role":"not known","role_id":"`+mock.ID(302)+`"`) {
		t.Error(a.text)
	}
	// An answer about another role doesn't count, and doesn't rename that one.
	l.Answers["roleManagement/directory/roleDefinitions/"+mock.ID(302)] = mock.Role(301, "Quoted")
	if a := l.admins(`{}`); strings.Contains(a.text, "Quoted") || !strings.Contains(a.text, `"role":"not known","role_id":"`+mock.ID(302)+`"`) {
		t.Error(a.text)
	}
	// Any other mistake is an error, and no shorter answer.
	l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/roleDefinitions/") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	_, err := l.asks("list_entra_admins", `{}`)
	l.fails("an outage", err, "/roleDefinitions/"+mock.ID(302)+": HTTP 503")
}

// The relay asks for at most 20 roles one by one.
func TestManyMissingRoles(t *testing.T) {
	l := start(t, usual)
	l.Definitions, l.Eligible, l.Assignments = nil, nil, nil
	for n := range 30 {
		l.Assignments = append(l.Assignments, mock.Assignment(n+1, 1, 500+n))
	}
	asked := 0
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/roleDefinitions/") {
			asked++
		}
		return false
	}
	if a := l.admins(`{}`); a.Total != 30 || asked != 20 {
		t.Errorf("%d roles, asked for %d", a.Total, asked)
	}
}

// The answer says that this directory doesn't have a group with a role, and blames no
// permission that the app has.
func TestRoleOfAnUnknownGroup(t *testing.T) {
	const gone, permission = "Groups with an admin role that this directory doesn't have: 1 (HTTP 404).", "can lack the permission GroupMember.Read.All"
	l := start(t, usual)
	l.Assignments = append(l.Assignments, mock.Assignment(9, 999, 301))
	l.Assignments[len(l.Assignments)-1]["principal"] = mock.Object{"@odata.type": "#microsoft.graph.group", "id": mock.ID(999), "displayName": "Partner helpers"}
	a := l.admins(`{}`)
	if !strings.Contains(a.notes(), gone) || strings.Contains(a.notes(), permission) || strings.Contains(a.notes(), "whose members the relay can't see") || !strings.Contains(a.text, "Partner helpers") {
		t.Error(a.notes())
	}
	for _, one := range a.Items {
		if one.ID == mock.ID(999) && one.Members != "not known" {
			t.Errorf("the members are %q", one.Members)
		}
	}
	// The relay takes a group that is in its list of groups as one of this directory, whatever the answer about its members is.
	l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/groups/"+mock.ID(103)+"/members") {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}
	if a := l.admins(`{}`); !strings.Contains(a.notes(), gone) || !strings.Contains(a.notes(), "whose members the relay can't see: 1.") {
		t.Error(a.notes())
	}
	// A group whose members are refused has a note of its own, and the permission is there, so it isn't the reason.
	l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/groups/"+mock.ID(103)+"/members") {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}
	if a := l.admins(`{}`); !strings.Contains(a.notes(), gone) || strings.Contains(a.notes(), permission) || !strings.Contains(a.notes(), "whose members the relay can't see: 1.") || !strings.Contains(a.notes(), "HTTP 403: the directory may not offer the list") {
		t.Error(a.notes())
	}
	l.spoil = nil
	l.Roles = mock.List{"User.Read.All", "RoleManagement.Read.Directory"}
	l.EndToken()
	if a := l.admins(`{}`); strings.Contains(a.notes(), gone) || !strings.Contains(a.notes(), permission) {
		t.Error(a.notes())
	}
}
